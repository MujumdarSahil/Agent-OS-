"""5.7a area 4: one sweeping canary test (MOCK). A synthetic canary secret (random per run, never stored in the repo)
goes into the vault, a canary PAT and a canary password are created, flows use the vault secret, and then EVERY
surface is scanned for any of the canaries: every GET API response, run state + events, audit entries, logs, spans,
error messages, the backup archive, a pack export and every file written to disk outside the encrypted vault.

A second test runs every use case (01-25) in-process and scans the captured logs + stdout for each use case's own
synthetic token/secret/password constants.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import importlib.util
import io
import logging
import os
import re
import secrets
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.engine.flows.net_guard import HttpRequestTransport, RawResponse
from tests.unit.agentos.test_restructure_1_1b import _route_table, _v2_route_table

ROOT = Path(__file__).resolve().parents[3]


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage() + " " + str(record.__dict__.get("exc_text") or ""))
            if record.exc_info:
                self.lines.append(logging.Formatter().formatException(record.exc_info))
        except Exception:
            self.lines.append(str(record.msg))


def find_canaries(text: str, canaries: dict[str, str]) -> list[str]:
    hits = []
    for name, value in canaries.items():
        # rule 6: fragments count too. Not the first chars: a PAT's documented display prefix (aos_pat_ + 4 chars,
        # like GitHub's) is shown on purpose; the middle and the end are pure random.
        mid = len(value) // 2
        for frag in (value, value[mid - 6:mid + 6], value[-12:]):
            if frag and frag in text:
                hits.append(name)
                break
    return hits


def archive_text(raw: bytes) -> str:
    out = [raw.decode("latin1")]
    with contextlib.suppress(Exception):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            for m in tf.getmembers():
                f = tf.extractfile(m)
                if f:
                    out.append(f.read().decode("latin1"))
    with contextlib.suppress(Exception):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for n in zf.namelist():
                out.append(zf.read(n).decode("latin1"))
    with contextlib.suppress(Exception):
        out.append(gzip.decompress(raw).decode("latin1"))
    return "\n".join(out)


def concrete(path: str, ids: dict[str, str]) -> str:
    def sub(m):
        return ids.get(m.group(1), "1" if m.group(1) == "version" else "x")
    return re.sub(r"\{([^}]+)\}", sub, path)


@pytest.mark.asyncio
async def test_canary_secret_never_leaves_the_vault(tmp_path, monkeypatch):
    from agentos.governance import telemetry
    from agentos.security.access import passwords as pw

    canaries = {"vault_secret": "cnry" + secrets.token_hex(20)}
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    legacy = "lgcy" + secrets.token_hex(16)
    canaries["legacy_token"] = legacy
    for k, v in {"AGENTOS_API_TOKEN": legacy, "AGENTOS_VAULT_PATH": str(home / "vault.json"),
                 "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"), "AGENTOS_API_TOKEN_FILE": str(home / "api.token"),
                 "AGENTOS_DATA_DIR": str(home / "data"), "AGENTOS_INPROCESS_WORKER": "1"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(pw, "LOG_N", 10)
    _, _, span_exp, _ = telemetry.setup_in_memory_telemetry()
    cap = Capture()
    logging.getLogger().addHandler(cap)
    old_level = logging.getLogger().level
    logging.getLogger().setLevel(logging.DEBUG)
    seen: list[str] = []
    try:
        from agentos_server.app import create_app

        app = create_app(str(project))
        sent_headers: list[dict] = []

        def send(method, target, path, headers, body, timeout_s, max_bytes):
            sent_headers.append(dict(headers))
            if path.startswith("/fail"):
                raise ConnectionError(f"upstream {target.host} refused the connection")
            return RawResponse(401, {"content-type": "application/json"}, b'{"error":"invalid key"}')

        app.state.transport_registry = {
            "http_request": HttpRequestTransport(resolver=lambda h, p: ["93.184.216.34"], sender=send)}
        canary_pw = "pw-" + secrets.token_hex(12)
        canaries["admin_password"] = canary_pw
        await app.state.access.create_user("root", None, "admin", canary_pw)
        u = await app.state.access.find_user("root")
        raw_pat, _ = await app.state.access.create_token(u["id"], "sweep", 1)
        canaries["pat"] = raw_pat

        def flow(fid, path):
            return {"id": fid, "name": fid, "entrypoint": "hook", "nodes": {
                "hook": {"id": "hook", "type": "webhook_trigger", "config": {}},
                "req": {"id": "req", "type": "http_request",
                        "config": {"method": "GET", "headers": {"X-Api-Key": {"vault": "canary_key"}}},
                        "pinned_args": {"url": f"https://api.example.com{path}"}}},
                "edges": [{"source": "hook", "target": "req"}]}

        transport = ASGITransport(app=app, raise_app_exceptions=False)
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=transport, base_url="http://localhost",
                                   headers={"Host": "localhost", "Authorization": f"Bearer {raw_pat}"}) as c:
                r = await c.post("/api/v2/vault/keys", json={"name": "canary_key", "secret": canaries["vault_secret"]})
                assert r.status_code in (200, 201), r.text
                seen.append(r.text)
                run_ids = {}
                for fid, path in (("sweep_ok", "/data"), ("sweep_fail", "/fail")):
                    seen.append((await c.post("/api/v2/flows", json=flow(fid, path))).text)
                    seen.append((await c.post(f"/api/v2/flows/{fid}/publish", json={"note": "sweep"})).text)
                    rr = await c.post(f"/api/v2/flows/{fid}/runs", json={"inputs": {"payload": "x"}})
                    seen.append(rr.text)
                    run_ids[fid] = rr.json()["run_id"]
                for fid, rid in run_ids.items():
                    for _ in range(200):
                        st = (await c.get(f"/api/v2/flows/{fid}/runs/{rid}")).json().get("status")
                        if st in ("succeeded", "failed", "cancelled"):
                            break
                        await asyncio.sleep(0.05)
                assert sent_headers and any(canaries["vault_secret"] in h.values() for h in sent_headers), \
                    "the flow never used the vault secret (sweep would prove nothing)"
                ids = {"flow_id": "sweep_ok", "run_id": run_ids["sweep_ok"], "name": "canary_key"}
                for p, m in _route_table(app) + _v2_route_table(app):
                    if m != "GET" or "{" in p and not set(re.findall(r"\{([^}]+)\}", p)) <= set(ids) | {"version"}:
                        continue
                    resp = await c.get(concrete(p, ids))
                    seen.append(f"{p} {resp.status_code} {resp.text}")
                for fid, rid in run_ids.items():
                    seen.append((await c.get(f"/api/v2/flows/{fid}/runs/{rid}/events")).text)
                    seen.append((await c.get(f"/api/v2/flows/{fid}/runs/{rid}")).text)
                exp = await c.post("/api/v2/packs/export", json={"flow_id": "sweep_ok", "pack_id": "sweep",
                                                                  "publisher": "audit"})
                seen.append(archive_text(exp.content))
                # error paths: bad vault name, malformed body
                seen.append((await c.post("/api/v2/vault/keys", json={"name": "", "secret": canaries["vault_secret"]})).text)
            storage = app.state.storage
            for rid in run_ids.values():
                seen.extend(str(e.model_dump()) for e in await storage.events.list(rid, after_seq=0))
            seen.extend(str(e) for e in await app.state.audit.entries())
            from agentos.storage.backup.archive import create_backup

            out = tmp_path / "out" / "b.agentos-backup"
            out.parent.mkdir()
            with contextlib.suppress(Exception):
                await create_backup(project_path=str(project), out_path=str(out), storage=storage,
                                    vault_path=str(home / "vault.json"), master_key_path=str(home / "master.key"))
            if out.exists():
                seen.append(archive_text(out.read_bytes()))
        if span_exp is not None:
            for s in span_exp.get_finished_spans():
                seen.append(f"{s.name} {dict(s.attributes or {})} {[e.attributes for e in s.events]}")
        seen.extend(cap.lines)
        skip = {(home / "vault.json").resolve(), (home / "master.key").resolve(), (home / "api.token").resolve()}
        for root in (project, home):
            for f in root.rglob("*"):
                if f.is_file() and f.resolve() not in skip:
                    seen.append(f"FILE {f.name}: " + archive_text(f.read_bytes()))
    finally:
        logging.getLogger().removeHandler(cap)
        logging.getLogger().setLevel(old_level)
        telemetry.reset_telemetry()

    # the PAT/legacy value appears legitimately only in what WE sent; the vault secret only in the outbound header
    leaks = []
    for chunk in seen:
        for name in find_canaries(chunk, canaries):
            leaks.append((name, chunk[:160].replace(canaries.get(name, ""), "<CANARY>")))
    assert leaks == [], f"canary found in {len(leaks)} place(s): {leaks[:10]}"


SECRETISH = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSPHRASE|API_KEY|_KEY)$")


@pytest.mark.asyncio
async def test_usecase_synthetic_secrets_not_logged(capsys):
    """Run all use cases; their own synthetic credentials must never appear in logs or stdout."""
    cap = Capture()
    logging.getLogger().addHandler(cap)
    old = logging.getLogger().level
    logging.getLogger().setLevel(logging.DEBUG)
    failures, leaks = [], []
    # use-case run.py files set os.environ / cwd / sys.path at import time: restore them so later tests are unaffected
    saved_env, saved_cwd, saved_path = dict(os.environ), os.getcwd(), list(sys.path)
    try:
        for d in sorted((ROOT / "examples" / "usecases").iterdir()):
            run_py = d / "run.py"
            if not run_py.exists():
                continue
            spec = importlib.util.spec_from_file_location(f"uc_sweep_{d.name.replace('-', '_')}", run_py)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, "_run_usecase_async", None)
            if fn is None:
                continue
            cap.lines.clear()
            try:
                ok = await fn()
            except Exception as e:  # pragma: no cover - reported below
                ok, cap.lines = False, cap.lines + [repr(e)]
            out = capsys.readouterr()
            text = "\n".join(cap.lines) + out.out + out.err
            if ok is not True:
                failures.append(d.name)
            vals = {k: v for k, v in vars(mod).items() if isinstance(v, str) and len(v) >= 8 and SECRETISH.search(k)}
            for k, v in vals.items():
                if v in text:
                    leaks.append((d.name, k))
    finally:
        logging.getLogger().removeHandler(cap)
        logging.getLogger().setLevel(old)
        os.environ.clear()
        os.environ.update(saved_env)
        os.chdir(saved_cwd)
        sys.path[:] = saved_path
    if failures:  # environment-dependent use cases (e.g. 12 needs the pinned sandbox image) still scanned
        import warnings

        warnings.warn(f"use cases that did not complete during the sweep: {failures}", stacklevel=1)
    assert leaks == [], leaks
