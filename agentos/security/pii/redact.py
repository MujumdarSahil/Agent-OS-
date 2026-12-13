"""6.2 (D7): redaction, the only way PII confidentiality comes down.

Used by the ``redact`` node and by the ``auto_redact`` option of sink nodes. Modes, per type:

- ``mask``: ``[pii:<type>]``; card ``[pii:card *1234]``; email ``[pii:email *@domain]``. Not reversible.
- ``hash``: ``[pii:<type>#<hmac16>]``, keyed with a per-install key derived from the master key. Deterministic,
  so the same value hashes the same within one install, but not reversible.
- ``tokenize``: ``[pii-token:<type>:<id>]``. Reversible only through the token vault, by an admin, and audited.

Label rule (sound by construction). The output keeps the inbound integrity. Its tags lose ``pii:<t>`` only for
the types that were redacted. Its confidentiality is the higher of the inbound base (its level without
detection raises, ``Label.base_confidentiality``) and the level of the PII types still tagged. So it drops only
for the redacted types, and never below where the value was before PII was found. Sources gain the redact node
(provenance), and the engine also writes a ``declassified`` event naming the removed types.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from agentos.engine.flows.labels import Label
from agentos.security.pii.detectors import PII_TYPES
from agentos.security.pii.policy import PiiPolicy, pii_types_of, tag

MODES = ("mask", "hash", "tokenize")


class RedactConfigError(ValueError):
    pass


@dataclass(frozen=True)
class RedactConfig:
    types: frozenset[str]  # PII types to redact; every enabled type when the config says "*"
    mode: str = "mask"
    modes: tuple[tuple[str, str], ...] = ()  # per-type overrides

    def mode_for(self, pii_type: str) -> str:
        return dict(self.modes).get(pii_type, self.mode)

    @classmethod
    def from_config(cls, cfg: dict[str, Any] | None) -> RedactConfig:
        cfg = cfg or {}
        raw_types = cfg.get("types") or ["*"]
        if not isinstance(raw_types, list) or not all(isinstance(t, str) for t in raw_types):
            raise RedactConfigError("redact.types must be a list of PII types or ['*']")
        types = frozenset(PII_TYPES) if "*" in raw_types else frozenset(raw_types)
        unknown = types - set(PII_TYPES)
        if unknown:
            raise RedactConfigError(f"unknown PII types: {sorted(unknown)}")
        mode = cfg.get("mode", "mask")
        modes = cfg.get("modes") or {}
        if mode not in MODES or not isinstance(modes, dict) or any(m not in MODES for m in modes.values()):
            raise RedactConfigError(f"redact mode must be one of {MODES}")
        if set(modes) - set(PII_TYPES):
            raise RedactConfigError("redact.modes keys must be PII types")
        return cls(types=types, mode=mode, modes=tuple(sorted(modes.items())))


def _mask(pii_type: str, value: str) -> str:
    if pii_type == "card":
        digits = "".join(c for c in value if c.isdigit())
        return f"[pii:card *{digits[-4:]}]"
    if pii_type == "email" and "@" in value:
        domain = value.rsplit("@", 1)[1].replace("]", "").replace("[", "")[:48]
        return f"[pii:email *@{domain}]"
    return f"[pii:{pii_type}]"


async def _replacement(pii_type: str, value: str, mode: str, vault: Any) -> str:
    if mode == "mask":
        return _mask(pii_type, value)
    if mode == "hash":
        return f"[pii:{pii_type}#{vault.keyed_hash(pii_type, value)}]"
    return await vault.redaction_token(pii_type, value)


async def redact_value(value: Any, cfg: RedactConfig, policy: PiiPolicy, vault: Any,
                       removed: set[str] | None = None, _depth: int = 0) -> Any:
    """``value`` with every detected span of ``cfg.types`` replaced; adds the replaced types to ``removed``."""
    removed = removed if removed is not None else set()
    if _depth > 32:
        return value
    if isinstance(value, str):
        out = value
        for f in reversed(policy.detect(value)):
            if f.type in cfg.types:
                out = out[:f.start] + await _replacement(f.type, f.value, cfg.mode_for(f.type), vault) + out[f.end:]
                removed.add(f.type)
        return out
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and abs(value) >= 10**8:
        s = str(value)
        red = await redact_value(s, cfg, policy, vault, removed, _depth + 1)
        return value if red == s else red
    if isinstance(value, dict):
        return {k: await redact_value(v, cfg, policy, vault, removed, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [await redact_value(v, cfg, policy, vault, removed, _depth + 1) for v in value]
    return value


def redacted_label(inbound: Label, redacted_types: Iterable[str], remaining_value: Any, policy: PiiPolicy,
                   node_id: str) -> Label:
    """The label after redaction (see the module docstring for the rule)."""
    drop = {tag(t) for t in redacted_types}
    tags = frozenset(t for t in inbound.tags if t not in drop)
    # PII still present in the value (types not asked for) keeps (or adds) its tag
    still = policy.types_in(remaining_value)
    tags = tags | {tag(t) for t in still}
    remaining_types = pii_types_of(Label(tags=tags))
    order = ["public", "internal", "confidential", "secret"]
    level = inbound.base
    if remaining_types:
        pii_level = policy.level_for(remaining_types)
        if order.index(pii_level) > order.index(level):
            level = pii_level
    return Label(integrity=inbound.integrity, confidentiality=level, sources=inbound.sources | {node_id},
                 tags=tags, base_confidentiality=inbound.base)


async def redact_args(args: dict[str, Any], labels: dict[str, Label], default: Label, cfg: RedactConfig,
                      policy: PiiPolicy, vault: Any, node_id: str,
                      skip: Iterable[str] = ()) -> tuple[dict[str, Any], dict[str, Label], dict[str, list[str]]]:
    """Redact every argument (except ``skip``, e.g. pinned args). Returns new args, labels and {arg: types}."""
    skip = set(skip)
    new_args: dict[str, Any] = {}
    new_labels: dict[str, Label] = dict(labels)
    removed_by_arg: dict[str, list[str]] = {}
    for name, value in args.items():
        if name in skip:
            new_args[name] = value
            continue
        removed: set[str] = set()
        red = await redact_value(value, cfg, policy, vault, removed)
        new_args[name] = red
        inbound = labels.get(name, default)
        # every requested type is gone from this value now (it was scanned in full), so its tag may go too
        new_labels[name] = redacted_label(inbound, cfg.types & (removed | pii_types_of(inbound)), red, policy,
                                          node_id)
        if removed:
            removed_by_arg[name] = sorted(removed)
    return new_args, new_labels, removed_by_arg
