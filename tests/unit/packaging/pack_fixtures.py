"""5.3 test fixtures: small packs v2 built in memory (MOCK; no network, no real keys).

FLOW_INTERNAL sends the (untrusted) LLM summary to an internal address: safe under the default test policy
(internal domain corp.local). FLOW_PARTNER sends it to partner.example: blocked unless the pack's OWN proposal
``internal_domain partner.example`` is approved (P12).
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentos.packs.manifest import build_pack_bytes, load_pack
from agentos.packs.signing import sign_manifest

TEMPLATE = "You summarise support tickets in two sentences. Never include personal data.\n"


def flow(fid: str, to: str, *, template: bool = True) -> dict[str, Any]:
    llm_cfg: dict[str, Any] = {"template_id": "templates/summary.md"} if template else {}
    return {
        "id": fid, "name": f"Pack flow {fid}", "entrypoint": "trig",
        "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
                  "sum": {"id": "sum", "type": "llm", "config": llm_cfg},
                  "send": {"id": "send", "type": "send_email", "config": {},
                           "pinned_args": {"to": to, "subject": "Ticket summary"}}},
        "edges": [{"source": "trig", "target": "sum", "arg_mapping": {"prompt": "payload"}},
                  {"source": "sum", "target": "send", "arg_mapping": {"body": "completion"}}],
    }


FLOW_INTERNAL = flow("pk_summary", "team@corp.local")
FLOW_PARTNER = flow("pk_partner", "ops@partner.example")

FLOWTESTS = {"cases": [{"flow_id": "pk_summary", "name": "summary is sent internally", "input": {"text": "hi"},
                        "mock_responses": {"sum": "Customer asks for a refund."},
                        "expectations": [{"kind": "status", "equals": "succeeded"},
                                         {"kind": "sink", "target": "send_email", "op": "called"}]}]}


def manifest(**over: Any) -> dict[str, Any]:
    m = {"schema": "agentpack/2", "id": "support-pack", "name": "Support pack", "version": "1.0.0",
         "publisher": "Acme Test Publisher", "description": "Test pack", "license": "MIT",
         "flows": ["flows/pk_summary.json"], "templates": ["templates/summary.md"],
         "kb_docs": ["kb/faq.md"], "flowtests": ["flowtests/pk_summary.json"],
         "required_secrets": [{"name": "SUPPORT_API_KEY", "description": "support desk API key"}],
         "required_connections": [{"provider": "google", "scopes": ["gmail.send"]}],
         "model_requirements": [{"flow": "pk_summary", "node": "sum", "capabilities": ["local-only ok"]}],
         "policy_proposals": []}
    m.update(over)
    return m


def files(extra_flows: Optional[list[dict[str, Any]]] = None) -> dict[str, bytes]:
    out = {"flows/pk_summary.json": json.dumps(FLOW_INTERNAL).encode(),
           "templates/summary.md": TEMPLATE.encode(),
           "kb/faq.md": b"# FAQ\n\nRefunds take 5 business days.\n",
           "flowtests/pk_summary.json": json.dumps(FLOWTESTS).encode()}
    for f in extra_flows or []:
        out[f"flows/{f['id']}.json"] = json.dumps(f).encode()
    return out


def build(*, key: Optional[Ed25519PrivateKey] = None, extra_flows: Optional[list[dict[str, Any]]] = None,
          **over: Any) -> bytes:
    fl = files(extra_flows)
    m = manifest(**over)
    if extra_flows:
        m["flows"] = sorted(set(m["flows"]) | {f"flows/{f['id']}.json" for f in extra_flows})
    unsigned = build_pack_bytes(m, fl)
    if key is None:
        return unsigned
    sig = sign_manifest(load_pack(unsigned).manifest_bytes, key)
    return build_pack_bytes(m, fl, signature=sig)


def partner_pack(version: str = "1.0.0", *, key: Optional[Ed25519PrivateKey] = None, to: Optional[str] = None,
                 proposals: Optional[list[dict[str, Any]]] = None) -> bytes:
    f = flow("pk_partner", to or "ops@partner.example")
    props = proposals if proposals is not None else [
        {"kind": "internal_domain", "value": "partner.example", "reason": "partner ops mailbox"}]
    return build(key=key, extra_flows=[f], version=version, policy_proposals=props)


def raw_zip(entries: list[tuple[Any, bytes]]) -> bytes:
    """Entries: (name or ZipInfo, data) written as-is (for malformed-archive tests)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def rewrite(pack: bytes, changes: dict[str, Optional[bytes]]) -> bytes:
    """Copy a pack zip replacing (bytes) or dropping (None) entries; other entries unchanged."""
    src = zipfile.ZipFile(io.BytesIO(pack))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for info in src.infolist():
            if info.filename in changes:
                if changes[info.filename] is not None:
                    zf.writestr(info.filename, changes[info.filename])
                continue
            zf.writestr(info.filename, src.read(info.filename))
        for name, data in changes.items():
            if name not in src.namelist() and data is not None:
                zf.writestr(name, data)
    return buf.getvalue()
