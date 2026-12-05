"""6.2 (D6): PII detection at the event boundary.

``pii_storage(storage)`` returns a view of a Storage whose ``events`` repository scans what the engine writes:

- ``node_succeeded``: each output key's label is joined with the PII label of that key's value (``pii:<type>``
  tags + the policy's confidentiality floor); the ``*`` label is joined with all of them. This covers every
  ingestion point (triggers, inbox, http_request/fetch_url, KB reads, uploads, agent and tool outputs) because
  every node's outputs pass through here.
- ``run_started``: the PII types of each run input are recorded in ``input_pii`` so the entry node's input labels
  can be joined with them.

Only ``Label.join`` is used, so detection can raise a label but never lower it.
"""

from __future__ import annotations

from typing import Any

from agentos.flows.labels import Label
from agentos.pii.policy import PiiPolicy, default_policy


def tag_output_labels(outputs: Any, output_labels: dict[str, Any], policy: PiiPolicy) -> dict[str, Any]:
    """Return ``output_labels`` (label dicts) joined with the PII found in ``outputs``."""
    if not isinstance(outputs, dict):
        return output_labels
    new = dict(output_labels)
    all_types: set[str] = set()
    for key, value in outputs.items():
        types = policy.types_in(value)
        if not types:
            continue
        all_types |= types
        extra = policy.label_for(types)
        base_raw = new.get(key, new.get("*"))
        base = Label.model_validate(base_raw) if base_raw is not None else Label.untrusted()
        new[key] = base.join(extra).model_dump(mode="json")
    if all_types:
        extra = policy.label_for(all_types)
        star = new.get("*")
        base = Label.model_validate(star) if star is not None else Label.untrusted()
        new["*"] = base.join(extra).model_dump(mode="json")
    return new


class PiiEventRepository:
    """Wraps an EventRepository; scans the data of appended events (see module docstring)."""

    _pii_wrapped = True

    def __init__(self, inner: Any, policy: PiiPolicy) -> None:
        self._inner = inner
        self._policy = policy

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def _scan(self, type: str, data: dict[str, Any] | None) -> dict[str, Any] | None:
        if not data:
            return data
        if type == "node_succeeded" and "outputs" in data:
            data = dict(data)
            data["output_labels"] = tag_output_labels(data.get("outputs"), data.get("output_labels") or {},
                                                      self._policy)
        elif type == "run_started" and isinstance(data.get("inputs"), dict):
            found = {k: sorted(self._policy.types_in(v)) for k, v in data["inputs"].items()}
            found = {k: v for k, v in found.items() if v}
            if found:
                data = dict(data)
                data["input_pii"] = found
        return data

    async def append(self, run_id: str, type: str, data: dict[str, Any] | None = None,
                     lease_id: str | None = None) -> Any:
        return await self._inner.append(run_id=run_id, type=type, data=self._scan(type, data), lease_id=lease_id)

    async def list(self, run_id: str, after_seq: int = 0) -> Any:
        return await self._inner.list(run_id, after_seq=after_seq)


class PiiStorage:
    """A Storage view whose ``events`` is a PiiEventRepository; every other attribute is the wrapped storage's."""

    _pii_wrapped = True

    def __init__(self, inner: Any, policy: PiiPolicy) -> None:
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "pii_policy", policy)
        object.__setattr__(self, "events", PiiEventRepository(inner.events, policy))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __setattr__(self, name: str, value: Any) -> None:  # caches set by helpers land on the real storage
        setattr(self._inner, name, value)

    @property
    def unwrapped(self) -> Any:
        return self._inner


def pii_storage(storage: Any, policy: PiiPolicy | None = None) -> Any:
    if storage is None or getattr(storage, "_pii_wrapped", False) or getattr(storage, "events", None) is None:
        return storage
    return PiiStorage(storage, policy or default_policy())
