"""5.3 (D5, owner decision 1A): the live SecurityPolicy = admin YAML base + APPROVED pack policy entries.

The policy object is shared by reference (engine, worker, notify, GitHub transport), so the overlay is applied IN
PLACE on that object from an immutable copy of the base. Pending, rejected and deactivated entries never reach it.
``trusted_tool`` entries are recorded and approvable but the 2.0 engine has no trusted-tool flag yet (every tool
output is untrusted), so approving one changes nothing at runtime (gap listed in docs/evidence/5.3.md).
"""

from __future__ import annotations

from typing import Any, Iterable

from agentos.engine.flows.policy import SecurityPolicy


def snapshot(policy: SecurityPolicy) -> SecurityPolicy:
    return policy.model_copy(deep=True)


def merged(base: SecurityPolicy, entries: Iterable[Any]) -> SecurityPolicy:
    """A NEW policy = base + the given entries (objects with kind/value/list/internal). Used for previews."""
    out = base.model_copy(deep=True)
    _apply(out, base, entries)
    return out


def apply_in_place(live: SecurityPolicy, base: SecurityPolicy, approved: Iterable[Any],
                   slack_from_channels: dict[str, bool] | None = None) -> None:
    _apply(live, base, approved, slack_from_channels)


def _apply(target: SecurityPolicy, base: SecurityPolicy, entries: Iterable[Any],
           slack_from_channels: dict[str, bool] | None = None) -> None:
    domains = set(base.internal_domains)
    allowlists = {k: list(v) for k, v in base.allowlists.items()}
    http = list(base.http_allowlist)
    slack = dict(slack_from_channels if slack_from_channels is not None else target.slack_channels)
    for e in entries:
        kind, value = getattr(e, "kind"), str(getattr(e, "value")).strip()
        if kind == "internal_domain":
            domains.add(value.lower())
        elif kind == "allowlist":
            lst = allowlists.setdefault(str(getattr(e, "list")), [])
            if value not in lst:
                lst.append(value)
        elif kind == "http_allowlist":
            if value.lower() not in http:
                http.append(value.lower())
        elif kind == "slack_channel":
            # only an existing admin-configured channel can be marked internal; a pack cannot create a channel
            if value in slack and getattr(e, "internal", False):
                slack[value] = True
        # trusted_tool: no runtime effect in 2.0 (see module docstring)
    target.internal_domains = domains
    target.allowlists = allowlists
    target.http_allowlist = http
    target.slack_channels = slack


def entry_effective_elsewhere(entry: Any, base: SecurityPolicy, others: Iterable[Any]) -> bool:
    """Would the same allowance stay in force without this entry (YAML base or another pack's approved entry)?"""
    k = getattr(entry, "key")
    if any(getattr(o, "key") == k for o in others):
        return True
    kind, value = entry.kind, str(entry.value).strip()
    if kind == "internal_domain":
        return value.lower() in base.internal_domains
    if kind == "allowlist":
        return value in base.allowlists.get(str(entry.list), [])
    if kind == "http_allowlist":
        return value.lower() in [h.lower() for h in base.http_allowlist]
    return False
