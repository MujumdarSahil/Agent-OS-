"""6.1 Part B: two-person approval through the ONE decide path (UI, Slack; MOCK, local fake Slack provider).

Distinct users; not the requester or the flow author; optional different groups; the decision applies only when the
last vote arrives (with every approver recorded); any reject ends it; votes belong to one wait (a new wait or a stale
version never counts them); race and replay. Company-rule waits (require_two_approvers) use the same path.
"""

from __future__ import annotations

import asyncio
import copy
import time

import pytest

from agentos.security.access import passwords as pw
from tests.unit.agentos.oauth.fake_provider import FakeProvider
from tests.integration.server.remote_approvals_env import FLOW, PASSWORD, SLACK_IDS, running, set_project_env

BENIGN = {"text": "Thanks, your ticket is solved."}


def two_person_flow(**cfg) -> dict:
    f = copy.deepcopy(FLOW)
    f["id"] = "two_person"
    f["nodes"]["gate"]["config"].update({"required_approvers": 2, **cfg})
    return f


DIRECT = {  # no approval node: the company rule parks the run at the sink itself
    "id": "direct_send", "name": "Direct send", "entrypoint": "trig",
    "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
              "send": {"id": "send", "type": "send_email", "config": {},
                       "pinned_args": {"to": "customer@corp.local", "subject": "Re: your ticket"}}},
    "edges": [{"source": "trig", "target": "send", "arg_mapping": {"body": "payload"}}],
}
TWO_FOR_EMAIL = "rules:\n  - id: two-for-email\n    kind: require_two_approvers\n    match: {sinks: [send_email]}\n"


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    return set_project_env(monkeypatch, tmp_path)


@pytest.fixture
def fake():
    f = FakeProvider().start()
    yield f
    f.stop()


async def ui_decide(env, user: str, rid: str, decision=True, node: str = "gate", **extra):
    c, csrf = await env.session(user)
    try:
        return await c.post(f"/api/v2/flows/{env.flow['id']}/runs/{rid}/approve",
                            json={"node_id": node, "decision": decision, **extra}, headers={"X-AgentOS-CSRF": csrf})
    finally:
        await c.aclose()


async def refusals(env, action: str = "approval.decide") -> list:
    return [e["details"].get("reason") for e in await env.app.state.audit.entries()
            if e["action"] == action and e["outcome"] == "refused"]


@pytest.mark.asyncio
async def test_two_distinct_approvers_needed_and_both_recorded(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow())
        rid = await env.start_run(BENIGN)

        r = await ui_decide(env, "alice", rid)
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "waiting" and r.json()["votes"] == 1 and r.json()["required_approvers"] == 2
        assert env.mt.sent_calls == [] and await env.decisions(rid) == []  # nothing applied yet
        v = (await env.admin.get(f"/api/v2/flows/two_person/runs/{rid}/approval-votes",
                                 params={"node_id": "gate"})).json()
        assert v["waiting"] and v["votes"] == 1 and v["approved_by"] == ["alice"] and v["args_hash"]

        # the same person again (another tab, a replayed request): refused, still one vote
        r = await ui_decide(env, "alice", rid)
        assert r.status_code == 409 and "already approved" in r.text
        assert "already_voted" in await refusals(env)

        # defense in depth: the engine itself refuses fewer distinct approvers than the wait needs
        from agentos.engine.flows.engine import FlowEngine
        from agentos.engine.flows.models import FlowDefinition
        from agentos.engine.flows.policy import SecurityPolicy

        eng = FlowEngine(flow=FlowDefinition.model_validate(two_person_flow()), storage=env.app.state.storage,
                         policy=SecurityPolicy())
        alice = {"user_id": env.users["alice"]["id"], "username": "alice"}
        for approvers in (None, [alice], [alice, dict(alice)]):
            with pytest.raises(ValueError, match="2 different approvers"):
                await eng.approve(run_id=rid, node_id="gate", decision=True, actor=alice, approvers=approvers)
        assert env.mt.sent_calls == [] and await env.decisions(rid) == []

        r = await ui_decide(env, "bob", rid)
        assert r.status_code == 200 and r.json()["status"] == "succeeded", r.text
        assert len(env.mt.sent_calls) == 1
        decs = await env.decisions(rid)
        assert len(decs) == 1
        assert [a["username"] for a in decs[0].data["approvers"]] == ["alice", "bob"]
        votes = [e for e in await env.app.state.audit.entries() if e["action"] == "approval.vote"]
        assert len(votes) == 1 and votes[0]["details"]["needed"] == 2


@pytest.mark.asyncio
async def test_slack_votes_use_the_same_path(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow())
        rid = await env.start_run(BENIGN)
        value = env.button_value()
        ts = int(time.time())
        r = await env.click_http(env.payload(value), ts=ts)  # alice
        assert "recorded (1 of 2)" in r.json()["text"], r.text
        assert env.mt.sent_calls == []
        r = await env.click_http(env.payload(value), ts=ts)  # the identical signed request replayed: dropped (5.2)
        assert r.status_code == 401
        r = await env.click_http(env.payload(value), ts=ts + 1)  # alice clicks again (a new, valid request)
        assert "already approved" in r.json()["text"]
        assert (await env.admin.get(f"/api/v2/flows/two_person/runs/{rid}/approval-votes",
                                    params={"node_id": "gate"})).json()["votes"] == 1
        r = await env.click_http(env.payload(value, user=SLACK_IDS["bob"]))
        assert r.json()["text"].startswith("Approved."), r.text
        await env.wait_status(rid, "succeeded")
        assert len(env.mt.sent_calls) == 1
        assert [a["via"] for a in (await env.decisions(rid))[0].data["approvers"]] == ["slack", "slack"]


@pytest.mark.asyncio
async def test_one_reject_ends_it_and_nothing_is_sent(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow())
        rid = await env.start_run(BENIGN)
        assert (await ui_decide(env, "alice", rid)).json()["votes"] == 1
        r = await ui_decide(env, "bob", rid, decision="reject")
        assert r.status_code == 200 and r.json()["status"] != "succeeded", r.text
        assert env.mt.sent_calls == []
        # decided: a late approve is refused by the engine (3.1 idempotency: "already decided"), nothing is sent
        assert (await ui_decide(env, "carol", rid)).status_code == 400
        assert env.mt.sent_calls == []


@pytest.mark.asyncio
async def test_requester_and_flow_author_cannot_approve(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow())
        acc = env.app.state.access
        for name in ("dana", "pat"):
            await acc.create_user(name, None, "admin", PASSWORD)
        # pat publishes v2 and promotes it, so pat is the author of the version the run uses
        pat, csrf = await env.session("pat")
        h = {"X-AgentOS-CSRF": csrf}
        assert (await pat.post("/api/v2/flows/two_person/publish", json={"note": "v2"}, headers=h)).status_code == 200
        r = await pat.post("/api/v2/flows/two_person/environments/production/promote", json={"version": 2}, headers=h)
        assert r.status_code == 200, r.text
        await pat.aclose()
        # dana starts the run
        dana, csrf = await env.session("dana")
        r = await dana.post("/api/v2/flows/two_person/runs", json={"inputs": BENIGN}, headers={"X-AgentOS-CSRF": csrf})
        assert r.status_code in (200, 201, 202), r.text
        rid = r.json()["run_id"]
        await dana.aclose()
        await env.wait_status(rid, "waiting")

        assert (await ui_decide(env, "dana", rid)).status_code == 403
        assert (await ui_decide(env, "pat", rid)).status_code == 403
        assert {"requester", "flow_author"} <= set(await refusals(env))
        assert (await ui_decide(env, "alice", rid)).json()["votes"] == 1
        assert (await ui_decide(env, "bob", rid)).json()["status"] == "succeeded"
        assert len(env.mt.sent_calls) == 1


@pytest.mark.asyncio
async def test_different_groups(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow(different_groups=True))
        acc = env.app.state.access
        for name, groups in (("alice", ["finance"]), ("bob", ["finance", "ops"]), ("carol", ["legal"])):
            await acc.update_user(env.users[name]["id"], groups=groups)
        rid = await env.start_run(BENIGN)
        assert (await ui_decide(env, "alice", rid)).json()["votes"] == 1
        r = await ui_decide(env, "bob", rid)  # shares "finance" with alice
        assert r.status_code == 403 and "different group" in r.text
        await acc.update_user(env.users["carol"]["id"], groups=[])
        assert (await ui_decide(env, "carol", rid)).status_code == 403  # no group at all
        assert {"same_group", "no_group"} <= set(await refusals(env))
        await acc.update_user(env.users["carol"]["id"], groups=["legal"])
        assert (await ui_decide(env, "carol", rid)).json()["status"] == "succeeded"
        assert len(env.mt.sent_calls) == 1


@pytest.mark.asyncio
async def test_groups_are_admin_set_validated_and_audited(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow())
        uid = env.users["alice"]["id"]
        r = await env.admin.put(f"/api/v2/users/{uid}", json={"groups": ["Finance", "finance", "ops"]})
        assert r.status_code == 200 and r.json()["groups"] == ["finance", "ops"]
        assert (await env.admin.put(f"/api/v2/users/{uid}", json={"groups": ["bad group!"]})).status_code == 400
        entries = [e for e in await env.app.state.audit.entries()
                   if e["action"] == "user.update" and e["details"].get("field") == "groups"]
        assert entries and entries[-1]["details"]["to"] == ["finance", "ops"]
        alice, csrf = await env.session("alice")  # an approver cannot set groups (admin-only route)
        r = await alice.put(f"/api/v2/users/{uid}", json={"groups": []}, headers={"X-AgentOS-CSRF": csrf})
        assert r.status_code == 403
        await alice.aclose()


@pytest.mark.asyncio
async def test_votes_belong_to_one_wait_and_a_stale_version_is_refused(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow())
        rid1 = await env.start_run(BENIGN)
        rid2 = await env.start_run({"text": "a different reply"})
        assert (await ui_decide(env, "alice", rid1)).json()["votes"] == 1
        v2 = (await env.admin.get(f"/api/v2/flows/two_person/runs/{rid2}/approval-votes",
                                  params={"node_id": "gate"})).json()
        assert v2["votes"] == 0  # another run (other arguments): nothing carried over
        r = await ui_decide(env, "bob", rid1, version=v2["version"] + 1000)
        assert r.status_code == 409 and "stale_version" in await refusals(env)
        assert env.mt.sent_calls == []


@pytest.mark.asyncio
async def test_race_two_approvers_at_once_applies_exactly_once(project, fake):
    async with running(project, fake) as env:
        await env.setup(flow=two_person_flow(required_approvers=3))
        rid = await env.start_run(BENIGN)
        rs = await asyncio.gather(*(ui_decide(env, u, rid) for u in ("alice", "bob", "carol", "alice")))
        # alice's second request either loses its slot (409 already voted) or arrives after the decision (the UI's
        # idempotent repeat of the same decision, 200): either way exactly one decision and one send
        assert all(r.status_code in (200, 409) for r in rs), [r.text for r in rs]
        assert len(env.mt.sent_calls) == 1
        decs = await env.decisions(rid)
        assert len(decs) == 1 and sorted(a["username"] for a in decs[0].data["approvers"]) == ["alice", "bob", "carol"]


@pytest.mark.asyncio
async def test_company_rule_two_approvers_at_the_sink(project, fake):
    async with running(project, fake) as env:
        await env.setup()
        r = await env.admin.put("/api/v2/company-rules", json={"yaml": TWO_FOR_EMAIL})
        assert r.status_code == 200, r.text
        env.flow = DIRECT
        assert (await env.admin.post("/api/v2/flows", json=DIRECT)).status_code == 201
        r = await env.admin.post("/api/v2/flows/direct_send/publish", json={"note": "6.1"})
        assert r.status_code == 200, r.text
        assert r.json().get("company_notes", {}).get("send", [{}])[0].get("rule_id") in (None, "two-for-email")
        assert (await env.admin.post("/api/v2/flows/direct_send/environments/production/promote",
                                     json={"version": 1})).status_code == 200
        rid = await env.start_run(BENIGN)
        r = await ui_decide(env, "alice", rid, node="send")
        assert r.json()["votes"] == 1 and env.mt.sent_calls == []
        r = await ui_decide(env, "bob", rid, node="send")
        assert r.json()["status"] == "succeeded", r.text
        assert len(env.mt.sent_calls) == 1


@pytest.mark.asyncio
async def test_invalid_required_approvers_is_refused_at_publish(project, fake):
    async with running(project, fake) as env:
        await env.setup()
        for value in (9, 0, True, "2"):
            bad = two_person_flow(required_approvers=value)
            bad["id"] = "bad_two"
            r = await env.admin.post("/api/v2/flows", json=bad)
            assert r.status_code == 400 and "config schema validation failed" in r.text, (value, r.text)


def test_analyzer_refuses_an_invalid_value_that_bypassed_the_schema():
    """Defense in depth: a stored definition is re-checked at publish by the analyzer (same function as runtime)."""
    from agentos.engine.flows.company_rules import required_approvers_of

    assert required_approvers_of({}) == {}
    assert required_approvers_of({"required_approvers": 2}) == {"required_approvers": 2, "different_groups": False}
    for bad in ({"required_approvers": 6}, {"required_approvers": True}, {"required_approvers": 2,
                                                                          "different_groups": "yes"}):
        with pytest.raises(ValueError):
            required_approvers_of(bad)
