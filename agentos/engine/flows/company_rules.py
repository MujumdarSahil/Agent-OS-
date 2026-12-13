"""6.1 company rules: organisation-wide policy written by admins in plain terms, evaluated by AgentOS (never an LLM).

Design: docs/evidence/6.1.md (D1 to D10). Summary:

- A ``CompanyRules`` document is typed and closed (Pydantic, ``extra="forbid"``, six rule kinds). YAML is only the
  exchange format: ``parse_rules_yaml`` uses ``yaml.safe_load`` (no anchors, aliases or tags; size cap) and then the
  model.
- STRICTER ONLY (D2): evaluation returns a ``CompanyVerdict`` whose effects are only ``deny`` and "needs N approvals".
  There is no permissive effect. The flow policy (``rules.evaluate_sink_argument_rule``) runs first and unchanged;
  callers add the company verdict on top. ``allow_only`` in ``restrict_destinations`` means "deny everything else".
- ONE EVALUATOR (D3): the static analyzer (publish) and the runtime sinks (engine, http_request, tool proxy) call
  ``evaluate_company_rules`` with a ``SinkCall``. At publish an argument whose value is not known yet makes a match
  "maybe": an annotation, never a publish refusal; at runtime every value is known.

No FastAPI or storage imports here (ports and adapters).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, time, timezone
from typing import Annotated, Any, Iterable, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agentos.engine.flows.destinations import CONFUSABLES, analyze, canonical_host, recipient_values
from agentos.engine.flows.labels import Label

MAX_YAML_BYTES = 64 * 1024
MAX_RULES = 200
CONF_ORDER = {"public": 0, "internal": 1, "confidential": 2, "secret": 3}
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
RULE_ID_RE = r"^[a-z0-9][a-z0-9_-]{0,63}$"
ARG_RE = r"^[A-Za-z_][A-Za-z0-9_]{0,40}$"
LOCAL_KEYWORD = "local"

Confidentiality = Literal["public", "internal", "confidential", "secret"]
SinkSideEffect = Literal["external_send", "write", "destructive"]
DestinationKind = Literal["email_domain", "http_host", "slack_channel", "github_repo"]
Match3 = Literal["yes", "no", "maybe"]

# Which destination a sink carries (D10). Sinks not listed have no destination AgentOS can name.
SINK_DESTINATION: dict[str, str] = {
    "send_email": "email_domain",
    "http_request": "http_host",
    "send_slack": "slack_channel",
    "github_issue": "github_repo",
}


# ---------------------------------------------------------------------------------------------------- the document


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AmountMatch(_Strict):
    """A numeric argument above a bound (e.g. ``amount > 50000``). A present, non-numeric value matches (fail closed)."""

    arg: str = Field(pattern=ARG_RE)
    gt: float

    @field_validator("gt")
    @classmethod
    def _finite(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("gt must be a finite number")
        return v


def _check_pii_types(v: list[str]) -> list[str]:
    from agentos.security.pii.detectors import PII_TYPES

    out = [t.strip().lower().removeprefix("pii:") for t in v]
    for t in out:
        if t != "*" and t not in PII_TYPES:
            raise ValueError(f"unknown PII type {t!r} (one of {', '.join(PII_TYPES)} or *)")
    return out


def _pii_hit(wanted: list[str], label: Label) -> bool:
    present = {t[4:] for t in label.tags if t.startswith("pii:")}
    return bool(present) if "*" in wanted else bool(present & set(wanted))


class SinkMatch(_Strict):
    """Which sink calls a rule applies to. Every given condition must hold (AND); an empty match = every sink."""

    sinks: list[str] = Field(default_factory=list, max_length=50)  # node / tool types, e.g. send_email, mcp.x.y
    side_effects: list[SinkSideEffect] = Field(default_factory=list)
    min_confidentiality: Optional[Confidentiality] = None  # data labelled this or above
    untrusted_only: bool = False  # only when the data reaching the sink is untrusted
    methods: list[str] = Field(default_factory=list, max_length=10)  # http_request methods
    external_destination: bool = False  # destination not internal / allowlisted by the admin security policy
    amount: Optional[AmountMatch] = None
    # 6.2 (D8): the data reaching the sink carries one of these PII tags ("*" = any PII); detected at runtime
    pii: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("pii")
    @classmethod
    def _pii_types(cls, v: list[str]) -> list[str]:
        return _check_pii_types(v)

    @field_validator("sinks")
    @classmethod
    def _sink_names(cls, v: list[str]) -> list[str]:
        for s in v:
            if not re.fullmatch(r"^[A-Za-z0-9_.:-]{1,120}$", s):
                raise ValueError(f"invalid sink name {s!r}")
        return v

    @field_validator("methods")
    @classmethod
    def _methods(cls, v: list[str]) -> list[str]:
        out = [m.upper() for m in v]
        for m in out:
            if m not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                raise ValueError(f"unknown HTTP method {m!r}")
        return out


class _RuleBase(_Strict):
    id: str = Field(pattern=RULE_ID_RE)
    description: str = Field(default="", max_length=500)
    enabled: bool = True


class ForbidRule(_RuleBase):
    """Matching sink calls never run (publish refused when it is certain; stopped at the sink at runtime)."""

    kind: Literal["forbid"]
    match: SinkMatch


class RequireApprovalRule(_RuleBase):
    """Matching sink calls wait for one approval (the run parks at the sink)."""

    kind: Literal["require_approval"]
    match: SinkMatch


class RequireTwoApproversRule(_RuleBase):
    """Matching sink calls wait for two distinct approvers, neither the requester nor the flow author."""

    kind: Literal["require_two_approvers"]
    match: SinkMatch
    different_groups: bool = False


class RestrictModelsRule(_RuleBase):
    """Data labelled ``min_confidentiality`` or above may only reach these model providers (``local`` = any local
    provider). Extends THREAT_MODEL T-13: the allowed set is intersected with the built-in local-only rule."""

    kind: Literal["restrict_models"]
    min_confidentiality: Optional[Confidentiality] = None
    # 6.2 (D8): data carrying one of these PII tags ("*" = any PII). With both conditions, both must hold.
    pii: list[str] = Field(default_factory=list, max_length=20)
    providers: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("pii")
    @classmethod
    def _pii_types(cls, v: list[str]) -> list[str]:
        return _check_pii_types(v)

    @model_validator(mode="after")
    def _some_condition(self) -> "RestrictModelsRule":
        if self.min_confidentiality is None and not self.pii:
            raise ValueError("restrict_models needs min_confidentiality, pii, or both")
        return self

    def applies(self, confidentiality: str, label: Optional[Label] = None) -> bool:
        if self.min_confidentiality is not None and CONF_ORDER[confidentiality] < CONF_ORDER[self.min_confidentiality]:
            return False
        if self.pii and (label is None or not _pii_hit(self.pii, label)):
            return False
        return True

    @field_validator("providers")
    @classmethod
    def _names(cls, v: list[str]) -> list[str]:
        out = [p.strip().lower() for p in v]
        for p in out:
            if not re.fullmatch(r"^[a-z0-9][a-z0-9_.-]{0,63}$", p):
                raise ValueError(f"invalid provider name {p!r}")
        return out


class RestrictDestinationsRule(_RuleBase):
    """Global deny list (exact after normalisation, ``*.suffix`` wildcards, look-alikes of an entry also denied) and an
    optional ``allow_only`` list (everything else denied). Never permits anything the flow policy refuses."""

    kind: Literal["restrict_destinations"]
    destination: DestinationKind
    deny: list[str] = Field(default_factory=list, max_length=1000)
    allow_only: Optional[list[str]] = Field(default=None, max_length=1000)
    match: SinkMatch = Field(default_factory=SinkMatch)

    @field_validator("deny", "allow_only")
    @classmethod
    def _entries(cls, v: Optional[list[str]]) -> Optional[list[str]]:
        if v is None:
            return v
        for e in v:
            if not isinstance(e, str) or not e.strip() or len(e) > 253:
                raise ValueError("destination entries are non-empty strings of at most 253 characters")
            if analyze(e.strip().lstrip("*."), "host").confusable:
                raise ValueError(f"destination entry {e!r} has look-alike characters")
        return v


class TimeWindowRule(_RuleBase):
    """Outside the window (document time zone, server clock) matching sends wait for one approval: queued, never sent
    silently."""

    kind: Literal["time_window"]
    days: list[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] = Field(min_length=1, max_length=7)
    start: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    match: SinkMatch = Field(default_factory=lambda: SinkMatch(side_effects=["external_send"]))

    @model_validator(mode="after")
    def _not_empty(self) -> "TimeWindowRule":
        if self.start == self.end:
            raise ValueError("start and end must differ")
        return self


CompanyRule = Annotated[
    Union[ForbidRule, RequireApprovalRule, RequireTwoApproversRule, RestrictModelsRule, RestrictDestinationsRule,
          TimeWindowRule],
    Field(discriminator="kind"),
]


class CompanyRules(_Strict):
    """The organisation's rules document (one active version at a time; versions kept by the server store)."""

    schema_version: Literal[1] = 1
    timezone: str = "UTC"
    # D5: changes need a second admin. The server refuses to turn it on with fewer than two admins.
    rules_change_approval: bool = False
    rules: list[CompanyRule] = Field(default_factory=list, max_length=MAX_RULES)

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        from zoneinfo import ZoneInfo

        try:
            ZoneInfo(v)
        except Exception as e:
            raise ValueError(f"unknown time zone {v!r} (use an IANA name such as Europe/Berlin)") from e
        return v

    @model_validator(mode="after")
    def _unique_ids(self) -> "CompanyRules":
        seen: set[str] = set()
        for r in self.rules:
            if r.id in seen:
                raise ValueError(f"duplicate rule id {r.id!r}")
            seen.add(r.id)
        return self

    def active(self) -> list[Any]:
        return [r for r in self.rules if r.enabled]


class RulesDocumentError(ValueError):
    """The rules YAML is not a valid document (message is safe to show)."""


def _explicit_tag(ev: Any) -> bool:
    tag = getattr(ev, "tag", None)
    if not tag:
        return False
    implicit = getattr(ev, "implicit", True)
    if isinstance(implicit, tuple):  # ScalarEvent: (plain, quoted)
        return not any(implicit)
    return not implicit


def parse_rules_yaml(text: str) -> CompanyRules:
    """YAML -> CompanyRules. Refuses big documents, anchors / aliases, tags and anything the model rejects (T-24)."""
    import yaml
    from pydantic import ValidationError

    if not isinstance(text, str):
        raise RulesDocumentError("rules must be YAML text")
    if len(text.encode("utf-8")) > MAX_YAML_BYTES:
        raise RulesDocumentError(f"rules document is larger than {MAX_YAML_BYTES // 1024} KiB")
    try:
        for ev in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(ev, yaml.AliasEvent) or getattr(ev, "anchor", None):
                raise RulesDocumentError("YAML anchors and aliases are not allowed in company rules")
            if _explicit_tag(ev):
                raise RulesDocumentError("YAML tags are not allowed in company rules")
        data = yaml.safe_load(text)
    except RulesDocumentError:
        raise
    except yaml.YAMLError as e:
        raise RulesDocumentError(f"invalid YAML: {str(e).splitlines()[0]}") from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise RulesDocumentError("the rules document must be a mapping with a 'rules' list")
    try:
        return CompanyRules.model_validate(data)
    except ValidationError as e:
        msgs = []
        for err in e.errors()[:20]:
            loc = ".".join(str(p) for p in err.get("loc", ()))
            msgs.append(f"{loc}: {err.get('msg')}" if loc else str(err.get("msg")))
        raise RulesDocumentError("; ".join(msgs)) from None


def rules_to_yaml(doc: CompanyRules) -> str:
    import yaml

    return yaml.safe_dump(doc.model_dump(mode="json"), sort_keys=False, allow_unicode=True)


# ---------------------------------------------------------------------------------------------------- evaluation


@dataclass(frozen=True)
class SinkCall:
    """One sink call as AgentOS sees it.

    ``known``: argument names whose value is known (None = all, i.e. runtime). At publish only pinned arguments and a
    fixed http_request URL are known. ``label``: the join of the labels reaching the sink (over-approximated at
    publish).
    """

    node_id: str
    sink_type: str
    side_effect: str
    label: Label
    args: dict[str, Any] = field(default_factory=dict)
    known: Optional[frozenset[str]] = None
    method: Optional[str] = None
    host: Optional[str] = None
    host_allowlisted: bool = False

    def is_known(self, arg: str) -> bool:
        return self.known is None or arg in self.known


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    kind: str
    effect: Literal["deny", "approval"]
    reason: str
    approvers: int = 0
    different_groups: bool = False
    maybe: bool = False  # publish time only: depends on a value known at runtime

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "kind": self.kind, "effect": self.effect, "reason": self.reason,
                "approvers": self.approvers, "different_groups": self.different_groups, "maybe": self.maybe}


@dataclass
class CompanyVerdict:
    """Only restricting effects (D2)."""

    hits: list[RuleHit] = field(default_factory=list)

    @property
    def denials(self) -> list[RuleHit]:
        return [h for h in self.hits if h.effect == "deny" and not h.maybe]

    @property
    def approvals_required(self) -> int:
        return max((h.approvers for h in self.hits if h.effect == "approval" and not h.maybe), default=0)

    @property
    def different_groups(self) -> bool:
        return any(h.different_groups for h in self.hits if h.effect == "approval" and not h.maybe)

    @property
    def approval_rule_ids(self) -> list[str]:
        return [h.rule_id for h in self.hits if h.effect == "approval" and not h.maybe]


def _conf_at_least(label: Label, level: Optional[str]) -> bool:
    return level is None or CONF_ORDER[label.confidentiality] >= CONF_ORDER[level]


def _destination_values(call: SinkCall, kind: str) -> Optional[list[str]]:
    """Destination strings of the call (None = not known yet)."""
    if kind == "http_host":
        if call.host is not None:
            return [call.host]
        return None if not call.is_known("url") else []
    arg = {"email_domain": "to", "slack_channel": "channel", "github_repo": "repo"}[kind]
    if not call.is_known(arg):
        return None
    return recipient_values(call.args.get(arg))


def _is_external(call: SinkCall, policy: Any) -> Match3:
    kind = SINK_DESTINATION.get(call.sink_type)
    if kind is None:
        # No nameable destination: an external send goes somewhere AgentOS cannot vouch for (fail closed)
        return "yes" if call.side_effect == "external_send" else "no"
    if kind == "http_host":
        if call.host is None:
            return "maybe" if not call.is_known("url") else "yes"
        return "no" if call.host_allowlisted else "yes"
    values = _destination_values(call, kind)
    if values is None:
        return "maybe"
    if not values:
        return "yes"  # a send without a recognisable destination is not internal
    for v in values:
        if kind == "email_domain" and not policy.is_internal_email(v):
            return "yes"
        if kind == "slack_channel" and not policy.is_internal_slack_channel(v):
            return "yes"
        if kind == "github_repo" and not policy.is_internal_github_repo(v):
            return "yes"
    return "no"


def _numeric(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(float(value)) else None
    if isinstance(value, str):
        try:
            num = float(value.strip().replace(",", "").replace("_", ""))
        except ValueError:
            return None
        return num if math.isfinite(num) else None
    return None


def _and(a: Match3, b: Match3) -> Match3:
    if "no" in (a, b):
        return "no"
    return "maybe" if "maybe" in (a, b) else "yes"


def match_call(m: SinkMatch, call: SinkCall, policy: Any) -> Match3:
    """Three-valued match of a ``SinkMatch`` against a call."""
    if call.side_effect not in ("external_send", "write", "destructive"):
        return "no"  # company rules govern sinks only
    if m.sinks and call.sink_type not in m.sinks:
        return "no"
    if m.side_effects and call.side_effect not in m.side_effects:
        return "no"
    if not _conf_at_least(call.label, m.min_confidentiality):
        return "no"
    if m.untrusted_only and call.label.integrity != "untrusted":
        return "no"
    if m.methods and (call.method or "").upper() not in m.methods:
        return "no"
    out: Match3 = "yes"
    if m.pii and not _pii_hit(m.pii, call.label):
        # PII is detected at runtime: at publish (call.known set) it may still arrive; at runtime it did not
        if call.known is None:
            return "no"
        out = "maybe"
    if m.external_destination:
        out = _and(out, _is_external(call, policy))
    if m.amount is not None:
        if not call.is_known(m.amount.arg):
            out = _and(out, "maybe")
        elif call.args.get(m.amount.arg) is None:
            out = _and(out, "no")
        else:
            num = _numeric(call.args.get(m.amount.arg))
            out = _and(out, "yes" if num is None or num > m.amount.gt else "no")  # non-numeric: fail closed
    return out


# Extra ASCII look-alikes for deny-list comparison (D10); the Cyrillic / Greek table comes from destinations.py.
_ASCII_SKELETON = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "!": "l", "3": "e", "5": "s", "$": "s",
                                 "7": "t"})


def skeleton(value: str) -> str:
    """A crude visual skeleton for look-alike comparison with a list entry (not the full Unicode confusables data)."""
    s = unicodedata.normalize("NFKC", value).casefold().strip().rstrip(".")
    s = "".join(CONFUSABLES.get(c, c) for c in s)
    s = s.translate(_ASCII_SKELETON)
    return s.replace("rn", "m").replace("vv", "w").replace("cl", "d")


def _norm(value: str) -> str:
    return canonical_host(value) or unicodedata.normalize("NFKC", value).casefold().strip().rstrip(".")


def _entry_matches(value: str, entry: str) -> bool:
    """Exact match after normalisation; ``*.suffix`` matches the suffix and every subdomain."""
    e = entry.strip().casefold()
    wildcard = e.startswith("*.")
    e = _norm(e[2:] if wildcard else e)
    v = _norm(value)
    return v == e or (wildcard and v.endswith("." + e))


def _entry_lookalike(value: str, entry: str) -> bool:
    e = entry.strip().casefold()
    wildcard = e.startswith("*.")
    sv, se = skeleton(value), skeleton(e[2:] if wildcard else e)
    return sv == se or (wildcard and sv.endswith("." + se))


def _dest_key(kind: str, value: str) -> str:
    """The part of a destination a list entry is compared with (email -> domain; else the value)."""
    if kind == "email_domain" and "@" in value:
        return value.strip().rsplit("@", 1)[1]
    return value.strip()


def destination_refusal(rule: RestrictDestinationsRule, kind: str, value: str) -> Optional[str]:
    key = _dest_key(kind, value)
    if analyze(key, "host" if kind in ("email_domain", "http_host") else "channel").confusable:
        return f"{value!r} has look-alike characters"
    for e in rule.deny:
        if _entry_matches(key, e):
            return f"{value!r} is on the company deny list ({e})"
        if _entry_lookalike(key, e):
            return f"{value!r} looks like {e!r}, which is on the company deny list"
    if rule.allow_only is not None and not any(_entry_matches(key, e) for e in rule.allow_only):
        return f"{value!r} is not on the company allow list for {kind.replace('_', ' ')}s"
    return None


def in_window(rule: TimeWindowRule, now: datetime, tz: str) -> bool:
    from zoneinfo import ZoneInfo

    local = now.astimezone(ZoneInfo(tz))
    day = DAYS[local.weekday()]
    t = local.time()
    start = time.fromisoformat(rule.start)
    end = time.fromisoformat(rule.end)
    if start < end:
        return day in rule.days and start <= t < end
    # overnight window (e.g. 22:00-06:00) belongs to the day it started
    if t >= start:
        return day in rule.days
    prev = DAYS[(local.weekday() - 1) % 7]
    return prev in rule.days and t < end


def evaluate_company_rules(rules: Optional[CompanyRules], call: SinkCall, policy: Any,
                           now: Optional[datetime] = None) -> CompanyVerdict:
    """The ONE evaluation of company rules for a sink call (publish and runtime). ``now`` None = publish time."""
    verdict = CompanyVerdict()
    if rules is None:
        return verdict
    for r in rules.active():
        if isinstance(r, RestrictModelsRule):
            continue
        m = match_call(r.match, call, policy)
        if m == "no":
            continue
        maybe = m == "maybe"
        if isinstance(r, ForbidRule):
            verdict.hits.append(RuleHit(r.id, r.kind, "deny", _desc(r, "forbidden by company rule"), maybe=maybe))
        elif isinstance(r, RequireApprovalRule):
            verdict.hits.append(RuleHit(r.id, r.kind, "approval", _desc(r, "needs approval by company rule"),
                                        approvers=1, maybe=maybe))
        elif isinstance(r, RequireTwoApproversRule):
            verdict.hits.append(RuleHit(r.id, r.kind, "approval", _desc(r, "needs two approvers by company rule"),
                                        approvers=2, different_groups=r.different_groups, maybe=maybe))
        elif isinstance(r, RestrictDestinationsRule):
            if SINK_DESTINATION.get(call.sink_type) != r.destination:
                continue
            values = _destination_values(call, r.destination)
            if values is None:
                verdict.hits.append(RuleHit(r.id, r.kind, "deny", _desc(r, "destination is checked at runtime"),
                                            maybe=True))
                continue
            for v in values:
                why = destination_refusal(r, r.destination, v)
                if why:
                    verdict.hits.append(RuleHit(r.id, r.kind, "deny", f"{_desc(r, 'company destination rule')}: {why}",
                                                maybe=maybe))
                    break
        elif isinstance(r, TimeWindowRule):
            if now is None:
                verdict.hits.append(RuleHit(r.id, r.kind, "approval",
                                            _desc(r, "outside business hours this send waits for approval"),
                                            approvers=1, maybe=True))
            elif not in_window(r, now, rules.timezone):
                verdict.hits.append(RuleHit(r.id, r.kind, "approval",
                                            _desc(r, "outside business hours: queued for approval"),
                                            approvers=1, maybe=maybe))
    return verdict


def _desc(rule: Any, default: str) -> str:
    text = rule.description.strip() if rule.description else default
    return f"Company rule {rule.id!r}: {text}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------------------------------- models (D9)


def allowed_model_providers(rules: Optional[CompanyRules], confidentiality: str,
                            label: Optional[Label] = None) -> Optional[frozenset[str]]:
    """Providers allowed for data at ``confidentiality`` (intersection of every matching restrict_models rule), or
    None when no rule restricts it. ``local`` in the set stands for every local provider. ``label`` (6.2) carries
    the PII tags that ``pii`` conditions read."""
    if rules is None:
        return None
    allowed: Optional[set[str]] = None
    for r in rules.active():
        if isinstance(r, RestrictModelsRule) and r.applies(confidentiality, label):
            allowed = set(r.providers) if allowed is None else allowed & set(r.providers)
    return None if allowed is None else frozenset(allowed)


def entry_is_local(entry: dict[str, Any]) -> bool:
    return bool(entry.get("local")) or entry.get("provider_type") in ("ollama", "local_openai")


def filter_chain(chain: Iterable[dict[str, Any]], allowed: Optional[frozenset[str]]) -> list[dict[str, Any]]:
    """Keep only chain entries a company rule allows. Never adds an entry (stricter only)."""
    chain = list(chain)
    if allowed is None:
        return chain
    return [e for e in chain if str(e.get("provider") or "").lower() in allowed
            or (LOCAL_KEYWORD in allowed and entry_is_local(e))]


# ---------------------------------------------------------------------------------------------------- helpers


def args_hash(node_id: str, args: Any) -> str:
    """Frozen-arguments hash shown to approvers and re-checked at the sink (D4, T-21)."""
    blob = json.dumps({"node": node_id, "args": args}, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


MAX_REQUIRED_APPROVERS = 5


def required_approvers_of(config: dict[str, Any]) -> dict[str, Any]:
    """6.1 Part B: an approval node's ``required_approvers`` (1-5, default 1) and ``different_groups`` (bool).
    An invalid value raises ValueError (the node fails; nothing downstream runs)."""
    n = config.get("required_approvers", 1)
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_REQUIRED_APPROVERS:
        raise ValueError(f"approval required_approvers must be a whole number 1-{MAX_REQUIRED_APPROVERS}")
    dg = config.get("different_groups", False)
    if not isinstance(dg, bool):
        raise ValueError("approval different_groups must be true or false")
    return {"required_approvers": n, "different_groups": dg} if n > 1 else {}
