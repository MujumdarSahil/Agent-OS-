"""5.4 tests for official packs (MOCK, temp dirs only): build, manifest hashes, optional signature,
default-policy + own-proposal static analysis, and verification of the 2 documented 5.3 policy gaps."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentos.engine.flows.models import FlowDefinition
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer
from agentos.engine.flows.tool_catalog import ToolCatalog
from agentos.integrations.knowledge.models import KBInfo
from tests.unit.packaging import pack_fixtures as pf
from agentos.packs import policy_overlay as ov
from agentos.packs.cli_ops import sign_file
from agentos.packs.manifest import ManifestV2, PolicyProposal, load_pack
from agentos.packs.official import (
    PUBLIC_KEY_FILENAME,
    get_official_pack_bytes,
    list_official_packs,
    official_packs_dir,
)
from agentos.packs.reader import PackReadError
from agentos.packs.signing import generate_keypair
from scripts.build_official_packs import build_and_verify

EXPECTED_PACKS = {
    "phishing-triage",
    "kb-assistant",
    "security-advisory-digest",
    "meeting-notes-to-tasks",
    "soc-alert-triage",
}


def test_official_packs_build_and_verify_hashes(tmp_path):
    rows = build_and_verify(tmp_path / "built")
    assert {r["id"] for r in rows} == EXPECTED_PACKS
    for r in rows:
        out = tmp_path / "built" / r["file"]
        lp = load_pack(out.read_bytes())
        assert lp.manifest.id == r["id"]
        assert (official_packs_dir() / r["id"] / "README.md").is_file()


def test_official_pack_tamper_refused(tmp_path):
    raw = get_official_pack_bytes("phishing-triage")
    tampered = pf.rewrite(raw, {"templates/triage.md": b"tampered"})
    try:
        load_pack(tampered)
    except PackReadError as err:
        assert err.code == "hash_mismatch"
    else:
        raise AssertionError("expected hash_mismatch on tampered official pack")


def test_official_packs_signed_with_throwaway_test_key(tmp_path):
    copy_dir = tmp_path / "official"
    shutil.copytree(official_packs_dir(), copy_dir)
    key_dir = tmp_path / "keys"
    priv, pub, _ = generate_keypair(key_dir)

    # Build + sign each pack in the temp copy (throwaway test key only), then install PUBLISHER_PUBLIC_KEY
    built = tmp_path / "built"
    rows = build_and_verify(built, base=copy_dir)
    for r in rows:
        pack_file = built / r["file"]
        sign_file(pack_file, priv)
        import zipfile
        with zipfile.ZipFile(pack_file) as zf:
            (copy_dir / r["id"] / "signature.json").write_bytes(zf.read("signature.json"))
    (copy_dir / PUBLIC_KEY_FILENAME).write_text(pub.read_text(encoding="utf-8"), encoding="utf-8")

    verified = build_and_verify(tmp_path / "rebuilt", base=copy_dir)
    assert all(r["signature"] == "trusted" for r in verified)
    gallery = list_official_packs(base=copy_dir)
    assert all(g["signature"]["state"] == "trusted" for g in gallery)


def test_official_packs_pass_static_analyzer_under_default_policy_plus_own_proposals():
    for pid in sorted(EXPECTED_PACKS):
        lp = load_pack(get_official_pack_bytes(pid))
        proposals = [PolicyProposal.model_validate(p) for p in lp.manifest.policy_proposals]
        pol = ov.merged(SecurityPolicy(), proposals)
        flow_doc = lp.json(lp.manifest.flows[0])
        fd = FlowDefinition(**flow_doc)
        catalog = None
        if lp.manifest.kb_docs:
            kb_id = f"pack-{pid}"
            catalog = ToolCatalog([], knowledge={kb_id: KBInfo(id=kb_id, confidentiality="internal",
                                                               allowed_flows=[fd.id])})
        res = StaticFlowAnalyzer(fd, policy=pol, tool_catalog=catalog).verify()
        assert res.is_valid, f"{pid} failed static analysis under default+proposals: {res.error_message}"


def test_stopped_packs_document_real_policy_gaps():
    """Prove the two stopped packs (support-inbox-triage, github-issue-digest) cannot pass under DEFAULT policy
    plus only 5.3 pack proposals without changing policy_overlay / manifest / sink rules."""
    # 1. send_slack under default SecurityPolicy() + slack_channel proposal cannot create a Slack channel
    slack_flow = FlowDefinition(**{
        "id": "support_triage_probe",
        "entrypoint": "trig",
        "nodes": {
            "trig": {"id": "trig", "type": "manual_trigger", "config": {}},
            "notify": {"id": "notify", "type": "send_slack", "config": {},
                       "pinned_args": {"channel": "support-triage"}},
        },
        "edges": [{"source": "trig", "target": "notify", "arg_mapping": {"text": "payload"}}],
    })
    slack_prop = PolicyProposal(kind="slack_channel", value="support-triage", internal=True, reason="internal")
    pol = ov.merged(SecurityPolicy(), [slack_prop])
    res_slack = StaticFlowAnalyzer(slack_flow, policy=pol).verify()
    assert not res_slack.is_valid
    assert any("not a configured Slack notification channel" in v.reason for v in res_slack.violations)

    # 2. github_issue under default SecurityPolicy(): ManifestV2 has no github_repo proposal kind
    try:
        ManifestV2.model_validate({
            "schema": "agentpack/2", "id": "probe", "name": "Probe", "version": "1.0.0", "publisher": "Test",
            "policy_proposals": [{"kind": "github_repo", "value": "acme/engineering"}],
        })
    except Exception:
        pass
    else:
        raise AssertionError("ManifestV2 unexpectedly accepted github_repo proposal")
    gh_flow = FlowDefinition(**{
        "id": "gh_probe",
        "entrypoint": "trig",
        "nodes": {
            "trig": {"id": "trig", "type": "manual_trigger", "config": {}},
            "app": {"id": "app", "type": "approval", "config": {"approves": {"sink_node": "gh", "args": ["body"]}}},
            "gh": {"id": "gh", "type": "github_issue", "config": {},
                   "pinned_args": {"repo": "acme/engineering", "title": "Digest"}},
        },
        "edges": [
            {"source": "trig", "target": "app", "arg_mapping": {"body": "payload"}},
            {"source": "app", "target": "gh", "arg_mapping": {"body": "body"}},
        ],
    })
    res_gh = StaticFlowAnalyzer(gh_flow, policy=SecurityPolicy()).verify()
    assert not res_gh.is_valid
    assert any("not on the admin allowlist" in v.reason for v in res_gh.violations)
    assert isinstance(Ed25519PrivateKey.generate(), Ed25519PrivateKey)
    assert json.dumps({"ok": True})
