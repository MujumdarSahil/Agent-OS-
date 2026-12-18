"""6.2 (D6): PII detection at the event boundary.

``pii_storage(storage)`` returns a view of a Storage whose ``events`` repository scans what the engine writes:

- ``node_succeeded``: each output key's label is joined with the PII label of that key's value (``pii:<type>``
  tags + the policy's confidentiality floor); the ``*`` label is joined with all of them. This covers every
  ingestion point (triggers, inbox, http_request/fetch_url, KB reads, uploads, agent and tool outputs) because
  every node's outputs pass through here.
- ``run_started``: the PII types of each run input are recorded in ``input_pii`` so the entry node's input labels
  can be joined with them.

Only ``Label.join`` is used, so detection can raise a label but never lower it.

D2 (owner decision): the event as STORED contains no detected PII. Every detected span in the event data, not
just outputs, is replaced by a storage token (``agentos.security.pii.tokens``) before the inner repository writes it. The
label keys are left alone; they hold no values. ``append`` returns the record with the original values, for the
engine's in-memory state. ``list`` turns tokens back into values. Every other reader of the event store, such as
the API, the UI stream, review, exports and backups, sees only tokens.
"""

from __future__ import annotations

from typing import Any

from agentos.engine.flows.labels import Label
from agentos.security.pii.policy import PiiPolicy, default_policy

_LABEL_KEYS = frozenset({"output_labels", "input_labels", "control_label", "label", "labels"})
FORGED_TOKEN_PREFIX = "[⁠[pii:"  # a word joiner breaks the token syntax; the text stays readable
_MAX_DEPTH = 32


async def tokenize_value(value: Any, policy: PiiPolicy, vault: Any, _depth: int = 0) -> Any:
    """``value`` with every detected PII span replaced by a storage token (JSON-like values only)."""
    if _depth > _MAX_DEPTH:
        return value
    if isinstance(value, str):
        # 6.2 (T-26): storage-token syntax that ARRIVES in data is defanged, so a forged "[[pii:card:<id>]]" copied
        # from another run can never be turned into that run's value when the engine reads its events back
        if "[[pii:" in value:
            value = value.replace("[[pii:", FORGED_TOKEN_PREFIX)
        found = policy.detect(value)
        if not found:
            return value
        out = value
        for f in reversed(found):  # right to left keeps earlier offsets valid
            out = out[:f.start] + await vault.storage_token(f.type, f.value) + out[f.end:]
        return out
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and abs(value) >= 10**8:
        s = str(value)
        found = policy.detect(s)
        if len(found) == 1 and found[0].start == 0 and found[0].end == len(s):
            return await vault.storage_token(found[0].type, s, as_int=True)
        return value
    if isinstance(value, dict):
        return {k: (v if k in _LABEL_KEYS else await tokenize_value(v, policy, vault, _depth + 1))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [await tokenize_value(v, policy, vault, _depth + 1) for v in value]
    return value


async def detokenize_value(value: Any, vault: Any, _depth: int = 0) -> Any:
    if _depth > _MAX_DEPTH:
        return value
    if isinstance(value, str):
        return await vault.detokenize_text(value) if "[[pii:" in value else value
    if isinstance(value, dict):
        return {k: (v if k in _LABEL_KEYS else await detokenize_value(v, vault, _depth + 1))
                for k, v in value.items()}
    if isinstance(value, list):
        return [await detokenize_value(v, vault, _depth + 1) for v in value]
    return value


def _with_data(record: Any, data: Any) -> Any:
    try:
        return record.model_copy(update={"data": data})
    except AttributeError:  # non-pydantic test doubles
        return record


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

    def __init__(self, inner: Any, policy: PiiPolicy, vault_factory: Any = None) -> None:
        self._inner = inner
        self._policy = policy
        self._vault_factory = vault_factory
        self._vault: Any = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def _get_vault(self) -> Any:
        if self._vault is None and self._vault_factory is not None:
            self._vault = self._vault_factory()
        return self._vault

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
        data = self._scan(type, data)
        vault = self._get_vault()
        stored = await tokenize_value(data, self._policy, vault) if (vault is not None and data) else data
        rec = await self._inner.append(run_id=run_id, type=type, data=stored, lease_id=lease_id)
        return _with_data(rec, data) if stored is not data else rec

    async def list(self, run_id: str, after_seq: int = 0) -> Any:
        records = await self._inner.list(run_id, after_seq=after_seq)
        vault = self._get_vault()
        if vault is None:
            return records
        out = []
        for rec in records:
            data = getattr(rec, "data", None)
            out.append(_with_data(rec, await detokenize_value(data, vault)) if data else rec)
        return out


class PiiRunRepository:
    """Wraps a RunRepository: ``outputs`` and ``error`` are stored tokenized, and the engine reads them back as
    values. ``list``, used by the API, is not wrapped, so the API only ever sees tokens."""

    _pii_wrapped = True

    def __init__(self, inner: Any, policy: PiiPolicy, vault_factory: Any) -> None:
        self._inner = inner
        self._policy = policy
        self._vault_factory = vault_factory

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def put(self, run: Any) -> None:
        vault = self._vault_factory()
        outputs = getattr(run, "outputs", None)
        error = getattr(run, "error", None)
        tok_out = await tokenize_value(outputs, self._policy, vault) if outputs else outputs
        tok_err = await tokenize_value(error, self._policy, vault) if error else error
        if tok_out is outputs and tok_err is error:
            return await self._inner.put(run)
        try:
            stored = run.model_copy(update={"outputs": tok_out, "error": tok_err})
        except AttributeError:  # non-pydantic test doubles are stored as they are
            stored = run
        return await self._inner.put(stored)

    async def get(self, run_id: str) -> Any:
        rec = await self._inner.get(run_id)
        if rec is None:
            return rec
        vault = self._vault_factory()
        outputs = getattr(rec, "outputs", None)
        error = getattr(rec, "error", None)
        if not (outputs or error):
            return rec
        try:
            return rec.model_copy(update={"outputs": await detokenize_value(outputs, vault),
                                          "error": await detokenize_value(error, vault)})
        except AttributeError:
            return rec


class PiiCheckpointRepository:
    """Wraps a CheckpointRepository: the snapshot ``state`` is stored tokenized (found by the 6.2 canary sweep: the
    v1 SQLite ``run_history.db`` held flow-run values in plaintext) and read back as values for ``resume``.
    ``list_runs``, used by the API, is not wrapped."""

    _pii_wrapped = True

    def __init__(self, inner: Any, policy: PiiPolicy, vault_factory: Any) -> None:
        self._inner = inner
        self._policy = policy
        self._vault_factory = vault_factory

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def save_checkpoint(self, mission_id: str, task_index: int, state: dict[str, Any]) -> None:
        stored = await tokenize_value(state, self._policy, self._vault_factory()) if state else state
        return await self._inner.save_checkpoint(mission_id=mission_id, task_index=task_index, state=stored)

    async def load_latest_checkpoint(self, mission_id: str) -> Any:
        cp = await self._inner.load_latest_checkpoint(mission_id)
        if not cp:
            return cp
        return await detokenize_value(cp, self._vault_factory())


class PiiStorage:
    """A Storage view whose ``events``, ``runs`` and ``checkpoints`` store detected PII as tokens; every other
    attribute is the wrapped storage's."""

    _pii_wrapped = True

    def __init__(self, inner: Any, policy: PiiPolicy) -> None:
        from agentos.security.pii.tokens import pii_vault_for

        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "pii_policy", policy)
        object.__setattr__(self, "events", PiiEventRepository(inner.events, policy, lambda: pii_vault_for(inner)))
        if getattr(inner, "runs", None) is not None:
            object.__setattr__(self, "runs", PiiRunRepository(inner.runs, policy, lambda: pii_vault_for(inner)))
        if getattr(inner, "checkpoints", None) is not None:
            object.__setattr__(self, "checkpoints",
                               PiiCheckpointRepository(inner.checkpoints, policy, lambda: pii_vault_for(inner)))
        from agentos.security.pii.scrub import install_log_filter

        install_log_filter()  # 6.2 (D9): any process that runs flows scrubs its logs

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
