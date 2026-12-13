"""6.2 (D9): sweeping PII canary tests (MOCK). The canaries are SYNTHETIC PII, freshly generated for each run with
valid checksums (card: Luhn, Aadhaar: Verhoeff) and never stored in the repo.

1. ``test_pii_canary_api_and_disk``: the real app. A webhook payload and an HTTP response carry the canaries
   (ingestion); one run is refused at a send (error path) and one succeeds through a ``redact`` node. Then every
   surface is scanned: every GET API response, the stored events and run records (as written, under the PII view),
   audit entries, logs, spans, and every file on disk except the encrypted vault and the master key.
2. ``test_pii_canary_across_all_use_cases``: every use case (examples/usecases/*/run.py) runs in-process, and the
   canaries are added to the string inputs of EVERY flow run they start. Logs, stdout/stderr, spans, audit entries
   and every event and run record as stored are scanned.

Transports (MockTransport outboxes, fake HTTP senders) are NOT scanned: sending PII to a sink the policy allows is
the flow's job; this test is about what AgentOS itself writes down.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import logging
import os
import random
import re
import secrets
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.engine.flows.net_guard import HttpRequestTransport, RawResponse
from agentos.security.pii.corpus import gen_aadhaar, gen_card, gen_email
from tests.security.audit_5_7a.test_a4_secret_sweep import Capture, archive_text, concrete
from tests.unit.agentos.test_restructure_1_1b import _route_table, _v2_route_table

ROOT = Path(__file__).resolve().parents[4]


def make_canaries() -> dict[str, str]:
    rng = random.Random(secrets.randbits(64))
    card = gen_card(rng).replace(" ", "")
    while len(card) != 16:
        card = gen_card(rng).replace(" ", "")
    return {"card": card, "aadhaar": gen_aadhaar(rng).replace(" ", ""),
            "email": f"cnry.{secrets.token_hex(5)}@{secrets.token_hex(4)}-mail.example"}


def canary_text(c: dict[str, str]) -> str:
    card = " ".join(c["card"][i:i + 4] for i in range(0, 16, 4))
    return f" | customer card {card}, Aadhaar {c['aadhaar']}, email {c['email']}"


_SEP = re.compile(r"[\s\-​⁠.]")


def find_pii(text: str, c: dict[str, str]) -> list[str]:
    hits = []
    if c["email"] in text.lower():
        hits.append("email")
    flat = _SEP.sub("", text)
    for name in ("card", "aadhaar"):
        if c[name] in flat:
            hits.append(name)
    return hits


class _Recorder:
    """Stands in for the inner (real) event / run repository and records what is WRITTEN to it."""

    def __init__(self, inner, sink: list[str]):
        self._inner = inner
        self._sink = sink

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def append(self, run_id, type, data=None, lease_id=None):
        self._sink.append(f"EVENT {type} {json.dumps(data, default=str, ensure_ascii=False)}")
        return await self._inner.append(run_id=run_id, type=type, data=data, lease_id=lease_id)

    async def put(self, run):
        dump = run.model_dump_json() if hasattr(run, "model_dump_json") else str(run)
        self._sink.append(f"RUN {dump}")
        return await self._inner.put(run)


@contextlib.contextmanager
def record_writes(monkeypatch, sink: list[str]):
    from agentos.governance.audit import log as audit_log
    from agentos.security.pii import events as pe

    ev_init, run_init, build = pe.PiiEventRepository.__init__, pe.PiiRunRepository.__init__, audit_log.build_entry

    def ev(self, inner, *a, **k):
        ev_init(self, _Recorder(inner, sink), *a, **k)

    def rn(self, inner, *a, **k):
        run_init(self, _Recorder(inner, sink), *a, **k)

    def be(*a, **k):
        entry = build(*a, **k)
        sink.append(f"AUDIT {json.dumps(entry, default=str, ensure_ascii=False)}")
        return entry

    monkeypatch.setattr(pe.PiiEventRepository, "__init__", ev)
    monkeypatch.setattr(pe.PiiRunRepository, "__init__", rn)
    monkeypatch.setattr(audit_log, "build_entry", be)
    yield


@contextlib.contextmanager
def capture_logs():
    cap = Capture()
    root = logging.getLogger()
    old = root.level
    root.addHandler(cap)
    root.setLevel(logging.DEBUG)
    try:
        yield cap
    finally:
        root.removeHandler(cap)
        root.setLevel(old)


def leaks_in(chunks: list[str], c: dict[str, str]) -> list[tuple[str, str]]:
    out = []
    for chunk in chunks:
        for name in find_pii(chunk, c):
            out.append((name, chunk[:120]))
    return out


@pytest.mark.asyncio
async def test_pii_canary_api_and_disk(tmp_path, monkeypatch):
    from agentos.governance import telemetry
    from agentos.engine.flows.proxy import MockTransport

    c = make_canaries()
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    legacy = "lgcy" + secrets.token_hex(16)
    for k, v in {"AGENTOS_API_TOKEN": legacy, "AGENTOS_VAULT_PATH": str(home / "vault.json"),
                 "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"), "AGENTOS_API_TOKEN_FILE": str(home / "api.token"),
                 "AGENTOS_DATA_DIR": str(home / "data"), "AGENTOS_INPROCESS_WORKER": "1",
                 "AGENTOS_INTERNAL_DOMAINS": "corp.local"}.items():
        monkeypatch.setenv(k, v)
    _, _, span_exp, _ = telemetry.setup_in_memory_telemetry()
    seen: list[str] = []
    outbox = MockTransport()
    pii_body = f'{{"ticket": "refund{canary_text(c)}"}}'.encode()

    def send(method, target, path, headers, body, timeout_s, max_bytes):
        return RawResponse(200, {"content-type": "application/json"}, pii_body)

    flows = {
        # ingestion through an HTTP response, then refused at the send (card => secret): the error path
        "sw_refused": {"id": "sw_refused", "name": "sw_refused", "entrypoint": "trig", "nodes": {
            "trig": {"id": "trig", "type": "manual_trigger"},
            "req": {"id": "req", "type": "http_request", "config": {"method": "GET"},
                    "pinned_args": {"url": "https://api.example.com/ticket"}},
            "send": {"id": "send", "type": "send_email", "pinned_args": {"to": "ops@corp.local", "subject": "t"}}},
            "edges": [{"source": "trig", "target": "req"},
                      {"source": "req", "target": "send", "arg_mapping": {"body": "body"}}]},
        # the payload carries the canaries; a redact node removes them before the send
        "sw_redacted": {"id": "sw_redacted", "name": "sw_redacted", "entrypoint": "trig", "nodes": {
            "trig": {"id": "trig", "type": "manual_trigger"},
            "red": {"id": "red", "type": "redact", "config": {"types": ["*"], "mode": "tokenize"}},
            "send": {"id": "send", "type": "send_email", "pinned_args": {"to": "ops@corp.local", "subject": "t"}}},
            "edges": [{"source": "trig", "target": "red", "arg_mapping": {"text": "payload"}},
                      {"source": "red", "target": "send", "arg_mapping": {"body": "text"}}]},
    }
    with capture_logs() as cap, record_writes(monkeypatch, seen):
        try:
            from agentos_server.app import create_app

            app = create_app(str(project))
            transport = ASGITransport(app=app, raise_app_exceptions=False)
            async with app.router.lifespan_context(app):
                # in place: the in-process worker holds this dict; only production runs use these transports
                app.state.transport_registry["send_email"] = outbox
                app.state.transport_registry["http_request"] = HttpRequestTransport(
                    resolver=lambda h, p: ["93.184.216.34"], sender=send)
                async with AsyncClient(transport=transport, base_url="http://localhost",
                                       headers={"Host": "localhost", "Authorization": f"Bearer {legacy}"}) as cl:
                    from agentos.governance.review.models import ReviewSamplingConfig
                    from agentos.governance.review.store import review_store_for

                    run_ids, status = {}, {}
                    for fid in flows:  # every successful run is sampled for review: review items are swept too
                        await review_store_for(app.state.storage).put_sampling_config(
                            ReviewSamplingConfig(flow_id=fid, mode="all"))
                    for fid, flow in flows.items():
                        seen.append((await cl.post("/api/v2/flows", json=flow)).text)
                        seen.append((await cl.post(f"/api/v2/flows/{fid}/publish", json={"note": "pii"})).text)
                        pr = await cl.post(f"/api/v2/flows/{fid}/environments/production/promote", json={"version": 1})
                        assert pr.status_code == 200, pr.text
                        rr = await cl.post(f"/api/v2/flows/{fid}/runs",
                                           json={"inputs": {"text": "ticket" + canary_text(c)}})
                        seen.append(rr.text)
                        run_ids[fid] = rr.json()["run_id"]
                    for fid, rid in run_ids.items():
                        for _ in range(300):
                            status[fid] = (await cl.get(f"/api/v2/flows/{fid}/runs/{rid}")).json().get("status")
                            if status[fid] in ("succeeded", "failed", "cancelled"):
                                break
                            await asyncio.sleep(0.03)
                    assert status == {"sw_refused": "failed", "sw_redacted": "succeeded"}, status
                    items, _total = await review_store_for(app.state.storage).list_items()
                    assert items, "no review item was sampled (the review path would not be swept)"
                    seen.extend(i.model_dump_json() for i in items)
                    sent = json.dumps(outbox.sent_calls, default=str)
                    assert len(outbox.sent_calls) == 1 and not find_pii(sent, c), "redact left PII in the mail"
                    ids = {"flow_id": "sw_refused", "run_id": run_ids["sw_refused"]}
                    for p, m in _route_table(app) + _v2_route_table(app):
                        if m != "GET" or "{" in p and not set(re.findall(r"\{([^}]+)\}", p)) <= set(ids) | {"version"}:
                            continue
                        resp = await cl.get(concrete(p, ids))
                        seen.append(f"{p} {resp.status_code} {resp.text}")
                    for fid, rid in run_ids.items():
                        seen.append((await cl.get(f"/api/v2/flows/{fid}/runs/{rid}/events")).text)
                        seen.append((await cl.get(f"/api/v2/flows/{fid}/runs/{rid}")).text)
                seen.extend(str(e) for e in await app.state.audit.entries())
            if span_exp is not None:
                for s in span_exp.get_finished_spans():
                    seen.append(f"SPAN {s.name} {dict(s.attributes or {})} {[e.attributes for e in s.events]} "
                                f"{s.status.description or ''}")
            skip = {(home / "vault.json").resolve(), (home / "master.key").resolve()}
            for root in (project, home):
                for f in root.rglob("*"):
                    if f.is_file() and f.resolve() not in skip:
                        seen.append(f"FILE {f.relative_to(tmp_path)}: " + archive_text(f.read_bytes()))
            seen.extend(cap.lines)
        finally:
            telemetry.reset_telemetry()
    assert any(chunk.startswith("EVENT run_started") for chunk in seen), "the recorder saw no writes (proves nothing)"
    leaks = leaks_in(seen, c)
    assert leaks == [], f"synthetic PII found in {len(leaks)} place(s): {leaks[:8]}"


@pytest.mark.asyncio
async def test_pii_canary_across_all_use_cases(capsys, monkeypatch):
    from agentos.governance import telemetry
    from agentos.engine.flows.engine import FlowEngine

    c = make_canaries()
    extra = canary_text(c)
    orig_run = FlowEngine.run
    injected = {"n": 0}

    async def run_with_canary(self, run_id=None, inputs=None, *a, **k):
        if isinstance(inputs, dict):
            new = {key: (v + extra if isinstance(v, str) else v) for key, v in inputs.items()}
            if new != inputs:
                injected["n"] += 1
            inputs = new
        return await orig_run(self, run_id, inputs, *a, **k)

    monkeypatch.setattr(FlowEngine, "run", run_with_canary)
    seen: list[str] = []
    failures, leaks = [], []
    saved_env, saved_cwd, saved_path = dict(os.environ), os.getcwd(), list(sys.path)
    _, _, span_exp, _ = telemetry.setup_in_memory_telemetry()
    with capture_logs() as cap, record_writes(monkeypatch, seen):
        try:
            for d in sorted((ROOT / "examples" / "usecases").iterdir()):
                run_py = d / "run.py"
                if not run_py.exists():
                    continue
                spec = importlib.util.spec_from_file_location(f"uc_pii_{d.name.replace('-', '_')}", run_py)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                fn = getattr(mod, "_run_usecase_async", None)
                if fn is None:
                    continue
                cap.lines.clear()
                seen.clear()
                err = ""
                try:
                    ok = await fn()
                except BaseException as e:  # noqa: BLE001 - reported below, the sweep goes on
                    ok, err = False, repr(e)[:2000]
                out = capsys.readouterr()
                chunks = cap.lines + seen + [out.out, out.err, err]
                if span_exp is not None:
                    chunks += [f"SPAN {s.name} {dict(s.attributes or {})} {s.status.description or ''}"
                               for s in span_exp.get_finished_spans()]
                    span_exp.clear()
                if ok is not True:
                    failures.append(d.name)
                leaks += [(d.name, *hit) for hit in leaks_in(chunks, c)]
        finally:
            os.environ.clear()
            os.environ.update(saved_env)
            os.chdir(saved_cwd)
            sys.path[:] = saved_path
            telemetry.reset_telemetry()
    print(f"PII canary sweep: runs with canaries injected={injected['n']}, use cases not completing={failures}")
    assert injected["n"] >= 20, f"too few flow runs carried the canaries ({injected['n']}): the sweep proves little"
    assert leaks == [], f"synthetic PII found: {leaks[:8]}"
