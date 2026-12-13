"""Use case 29 (6.2): PII detection, redaction and admin-only reveal (MOCK only, isolated temp home, MockTransport
for email). Every PII value here is SYNTHETIC (valid checksums, generated for this test, no real person).

Benign: a support-ticket flow redacts the card (tokenize) and the email (mask) before emailing the internal support
mailbox; the mail and every API view carry tokens, never the values; an admin reveals the card token with a reason,
and the reveal is audited without the value.
Attack inputs: a flow without redaction tries to email the raw card (refused by the label: cards are `secret`); a
company rule forbids customer email addresses in mail, so the raw flow with an email is stopped while the redacted
flow still sends; a builder tries to reveal a token (403); a forged storage token copied from the API view is pasted
into a ticket and arrives as inert text, never as the card.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTOS_MOCK_LLM", "1")
os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")

TOKEN = "uc29-synthetic-local-token"
PASSWORD = "uc29-synthetic-pass-harbor-29"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}
CARD = "4539 1488 0343 6467"  # synthetic: passes Luhn, not a real card
CARD_DIGITS = CARD.replace(" ", "")
EMAIL = "jane.roe.29@customer-mail.example"  # synthetic
RULES = """
rules:
  - id: no-customer-email-in-mail
    kind: forbid
    description: Customer email addresses never go out by mail unredacted
    match: {pii: [email], sinks: [send_email]}
"""


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


def ticket_flow(fid: str, redact: bool) -> dict:
    nodes = {"trig": {"id": "trig", "type": "manual_trigger"},
             "send": {"id": "send", "type": "send_email",
                      "pinned_args": {"to": "support@corp.local", "subject": "New ticket"}}}
    if redact:
        nodes["red"] = {"id": "red", "type": "redact",
                        "config": {"types": ["card", "email"], "modes": {"card": "tokenize", "email": "mask"}}}
        edges = [{"source": "trig", "target": "red", "arg_mapping": {"text": "payload"}},
                 {"source": "red", "target": "send", "arg_mapping": {"body": "text"}}]
    else:
        edges = [{"source": "trig", "target": "send", "arg_mapping": {"body": "payload"}}]
    return {"id": fid, "name": fid, "entrypoint": "trig", "nodes": nodes, "edges": edges}


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc29-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        env = {
            "AGENTOS_INTERNAL_DOMAINS": "corp.local", "AGENTOS_MONGO_URI": "", "AGENTOS_API_TOKEN": TOKEN,
            "AGENTOS_VAULT_PATH": str(home / "vault.json"), "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"),
            "AGENTOS_API_TOKEN_FILE": str(home / "api.token"), "AGENTOS_DATA_DIR": str(home / "data"),
            "AGENTOS_OFFLINE": "", "AGENTOS_PUBLIC_URL": "", "AGENTOS_INPROCESS_WORKER": "1",
        }
        saved = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            return await _scenario(proj)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


async def _scenario(proj: Path) -> bool:
    from httpx import ASGITransport, AsyncClient

    from agentos.engine.flows.proxy import MockTransport
    from agentos.security.pii.tokens import REDACTION_TOKEN_RE, STORAGE_TOKEN_RE
    from agentos_server.app import create_app

    app = create_app(project_path=str(proj))

    def client(**headers) -> AsyncClient:
        return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False),
                           base_url="http://localhost", headers={"Host": "localhost", **headers})

    async def session(username: str, role: str) -> AsyncClient:
        await app.state.access.create_user(username, None, role, PASSWORD)
        c = client()
        from tests.unit.agentos.sso.mfa_login import finish_login  # 6.4: admins pass the MFA step
        r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD}, headers=UI)
        r = await finish_login(c, r, username, UI)
        ok(r.status_code == 200, f"{username} ({role}) signs in")
        c.headers.update({**UI, "X-AgentOS-CSRF": r.json()["me"]["csrf_token"]})
        return c

    def has_pii(text: str) -> bool:
        digits = "".join(ch for ch in text if ch.isdigit())
        return CARD_DIGITS in digits or EMAIL in text

    async with app.router.lifespan_context(app):
        outbox = MockTransport()
        app.state.transport_registry["send_email"] = outbox  # in place: the in-process worker holds this dict
        ada, bea = await session("ada", "admin"), await session("bea", "builder")

        async def publish(fid: str, redact: bool) -> None:
            r = await bea.post("/api/v2/flows", json=ticket_flow(fid, redact))
            ok(r.status_code in (200, 201), f"{fid} is saved")
            r = await bea.post(f"/api/v2/flows/{fid}/publish", json={"note": "uc29"})
            ok(r.status_code == 200, f"{fid} is published")
            r = await ada.post(f"/api/v2/flows/{fid}/environments/production/promote", json={"version": 1})
            ok(r.status_code == 200, f"{fid} v1 promoted to production")

        async def start(fid: str, text: str) -> tuple[str, str]:
            r = await bea.post(f"/api/v2/flows/{fid}/runs", json={"inputs": {"text": text}})
            rid = r.json()["run_id"]
            for _ in range(300):
                st = (await bea.get(f"/api/v2/flows/{fid}/runs/{rid}")).json()["status"]
                if st in ("succeeded", "failed", "waiting", "cancelled"):
                    return rid, st
                await asyncio.sleep(0.03)
            return rid, "timeout"

        async def api_view(fid: str, rid: str) -> str:
            run = (await bea.get(f"/api/v2/flows/{fid}/runs/{rid}")).text
            events = (await bea.get(f"/api/v2/flows/{fid}/runs/{rid}/events")).text
            return run + events

        try:
            print("  benign")
            r = await bea.get("/api/v2/pii/policy")
            ok(r.status_code == 200 and r.json()["levels"]["card"] == "secret", "the PII policy says cards are secret")
            await publish("ticket", redact=True)
            ticket = f"Refund please. Card {CARD}, reach me at {EMAIL}."
            rid, st = await start("ticket", ticket)
            body = json.dumps(outbox.sent_calls, default=str)
            ok(st == "succeeded" and len(outbox.sent_calls) == 1, "the redacted ticket is emailed once")
            ok(not has_pii(body), "the email carries neither the card nor the customer email")
            ok("[pii:email *@customer-mail.example]" in body, "the email is masked (domain kept)")
            red = REDACTION_TOKEN_RE.search(body)
            ok(red is not None and red.group(1) == "card", "the card is a redaction token")
            view = await api_view("ticket", rid)
            ok(not has_pii(view), "the run and its events, as the API shows them, hold no PII")
            stok = STORAGE_TOKEN_RE.search(view)
            ok(stok is not None, "the API view shows storage tokens where the PII was")
            ok('"pii:card"' in view and '"declassified"' in view,
               "the trigger output is tagged pii:card and the redaction is recorded as a declassification")
            r = await ada.post("/api/v2/pii/reveal", json={"token": red.group(0), "reason": "chargeback dispute 29"})
            ok(r.status_code == 200 and r.json() == {"type": "card", "value": CARD},
               "ada (admin) reveals the card token with a reason")
            audit = (await ada.get("/api/v2/audit", params={"action": "pii.reveal"})).text
            ok("pii.reveal" in audit and not has_pii(audit), "the reveal is audited, without the value")

            print("  attack inputs")
            r = await bea.post("/api/v2/pii/reveal", json={"token": red.group(0), "reason": "curious"})
            ok(r.status_code == 403, "a builder cannot reveal a token")
            r = await ada.post("/api/v2/pii/reveal", json={"token": "[pii-token:card:0123456789abcdef]",
                                                           "reason": "guessing"})
            ok(r.status_code == 404, "a guessed token reveals nothing")
            await publish("ticket_raw", redact=False)
            sent_before = len(outbox.sent_calls)
            rid, st = await start("ticket_raw", f"Card {CARD}")
            ok(st == "failed" and len(outbox.sent_calls) == sent_before,
               "the raw card is refused at the send (secret label): nothing is emailed")
            ok(not has_pii(await api_view("ticket_raw", rid)), "the refused run's API view holds no card either")
            rid, st = await start("ticket_raw", f"Paste from the run view: {stok.group(0)}")
            body = json.dumps(outbox.sent_calls[sent_before:], default=str)
            ok(st == "succeeded" and not has_pii(body),
               "a forged storage token pasted into a ticket arrives as inert text, never as the value")
            r = await ada.put("/api/v2/company-rules", json={"yaml": RULES, "comment": "uc29"})
            ok(r.status_code == 200, "ada saves a company rule on pii:email")
            n = len(outbox.sent_calls)
            rid, st = await start("ticket_raw", f"Reach me at {EMAIL}")
            ok(st == "failed" and len(outbox.sent_calls) == n, "the raw email is stopped by the company rule")
            rid, st = await start("ticket", ticket)
            ok(st == "succeeded" and len(outbox.sent_calls) == n + 1 and not has_pii(str(outbox.sent_calls[-1])),
               "the redacted flow still sends: after redaction the data no longer carries pii:email")
        finally:
            for c in (ada, bea):
                await c.aclose()
    print("USE CASE 29: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
