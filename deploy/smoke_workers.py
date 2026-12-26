"""docker-compose smoke for separate flow workers (6.6-pre). Standard library only.

Called by the CI job ``docker-compose-smoke`` (.github/workflows/ci.yml) after the stack is restarted with
``AGENTOS_EXTERNAL_WORKERS=1 docker compose --profile workers up``. The API then runs NO flows itself,
so a run can only finish if a ``worker`` container (``AGENTOS_ROLE=worker``) leased it from Redis.

Checks: over the loopback port with the local API token (an admin password login needs MFA since 6.4), publish +
promote a trigger -> llm flow (MOCK LLM in the stack), start N runs; every run reaches ``succeeded`` with exactly one
run_started and one run_succeeded event.

Usage: SMOKE_API_TOKEN="$(docker compose -f deploy/docker-compose.yml exec -T agentos cat /data/agentos/api.token)" \
       python deploy/smoke_workers.py [--runs 6]      (the token is read from the env, never printed)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE = "http://127.0.0.1:8000"
FLOW = {
    "id": f"compose_worker_smoke_{uuid.uuid4().hex[:8]}", "name": "compose worker smoke", "entrypoint": "trig",
    "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
              "sum": {"id": "sum", "type": "llm", "config": {}}},
    "edges": [{"source": "trig", "target": "sum", "arg_mapping": {"prompt": "payload"}}],
}


class Client:
    def __init__(self, token: str) -> None:
        self.token = token

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"}
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                raw = r.read().decode("utf-8")
                return r.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw[:200]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--token-env", default="SMOKE_API_TOKEN")
    ap.add_argument("--runs", type=int, default=6)
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("--expect-unprocessed", type=float, default=0, metavar="SECONDS",
                    help="start one run and require it to stay queued this long (no worker may run flows: "
                         "the API's in-process worker must be off and the worker containers stopped)")
    a = ap.parse_args()
    token = os.environ.get(a.token_env, "").strip()
    if not token:
        print(f"set {a.token_env}")
        return 2

    c = Client(token)
    code, body = c.call("POST", "/api/v2/flows", FLOW)
    assert code == 201, (code, body)
    code, body = c.call("POST", f"/api/v2/flows/{FLOW['id']}/publish", {"note": "compose worker smoke"})
    assert code == 200, (code, body)
    version = body.get("version", 1) if isinstance(body, dict) else 1
    code, body = c.call("POST", f"/api/v2/flows/{FLOW['id']}/environments/production/promote", {"version": version})
    assert code == 200, (code, body)

    if a.expect_unprocessed:
        code, body = c.call("POST", f"/api/v2/flows/{FLOW['id']}/runs", {"inputs": {"text": "nobody runs this"}})
        assert code in (200, 201, 202) and isinstance(body, dict), (code, body)
        rid = body["run_id"]
        time.sleep(a.expect_unprocessed)
        code, body = c.call("GET", f"/api/v2/flows/{FLOW['id']}/runs/{rid}")
        status = body.get("status") if isinstance(body, dict) else None
        if status not in ("queued", "pending"):
            print(f"FAIL: run is {status!r} after {a.expect_unprocessed:.0f}s with no worker (the API ran it?)")
            return 1
        print(f"no-worker check OK: run stayed {status} for {a.expect_unprocessed:.0f}s (the API runs no flows)")
        return 0

    run_ids = []
    for i in range(a.runs):
        code, body = c.call("POST", f"/api/v2/flows/{FLOW['id']}/runs", {"inputs": {"text": f"smoke {i}"}})
        assert code in (200, 201, 202) and isinstance(body, dict), (code, body)
        run_ids.append(body["run_id"])

    deadline = time.monotonic() + a.timeout
    pending = set(run_ids)
    while pending and time.monotonic() < deadline:
        for rid in list(pending):
            code, body = c.call("GET", f"/api/v2/flows/{FLOW['id']}/runs/{rid}")
            status = body.get("status") if isinstance(body, dict) else None
            if code == 200 and status in ("succeeded", "failed", "cancelled"):
                assert status == "succeeded", (rid, status)
                pending.discard(rid)
        time.sleep(0.5)
    if pending:
        print(f"FAIL: {len(pending)} run(s) never finished (is a worker container running?)")
        return 1

    for rid in run_ids:
        code, events = c.call("GET", f"/api/v2/flows/{FLOW['id']}/runs/{rid}/events")
        assert code == 200 and isinstance(events, list), code
        types = [e.get("type") for e in events]
        assert types.count("run_started") == 1 and types.count("run_succeeded") == 1, (rid, types)
    print(f"compose smoke OK: {len(run_ids)} runs succeeded exactly once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
