"""
Standalone storage backend: today's v1 project layout, no server needed.

  agents, squads (crews), missions -> <project>/{agents,crews,missions}/*.yaml via project_ops
  checkpoints                      -> SQLiteCheckpointStore at <project>/checkpoints/run_history.db
  tools (stored), MCP servers,
  provider configs, runs, events   -> JSON under <project>/.agentos/
  credentials (encrypted)          -> one JSON file, default ~/.agentos/vault.json

Single-process: event sequence numbers are serialised with an in-process lock.
"""

import asyncio
import glob
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, Generic, List, Optional, Type, TypeVar

import yaml
from pydantic import BaseModel

from agentos.storage import project_ops
from agentos.storage.checkpoint import SQLiteCheckpointStore
from agentos.storage.config_models import CrewYAMLConfig
from agentos.storage.models import (
    AgentRecord,
    EncryptedSecretRecord,
    EventRecord,
    FlowRecord,
    PROJECT_SETTINGS,
    MCPServerRecord,
    MissionRecord,
    ProjectSettingsRecord,
    ProviderConfigRecord,
    RunRecord,
    ScheduleRecord,
    SquadRecord,
    ToolRecord,
    WebhookRecord,
    entity_key,
    utcnow,
)
from agentos.storage.atomic import atomic_write_text
from agentos.storage.ports import DuplicateIdempotencyKeyError, FencingTokenError, ReadOnlyEntityError, Storage

M = TypeVar("M", bound=BaseModel)

_SAFE_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]*")


def safe_key(name: str) -> str:
    """Slug a name and refuse anything that could escape its directory."""
    key = entity_key(name)
    if not _SAFE_KEY.fullmatch(key) or ".." in key:
        raise ValueError(f"Invalid entity name for file storage: {name!r}")
    return key


def _atomic_write(path: Path, text: str, private: bool = False) -> None:
    """Temp file in the same folder, flush + fsync, then os.replace (see agentos.storage.atomic)."""
    atomic_write_text(path, text, private=private)


class CorruptStoreError(ValueError):
    """A store file exists but cannot be parsed. It is never overwritten automatically."""


# ---------------------------------------------------------------------------
# v1 YAML entities
# ---------------------------------------------------------------------------

class FileAgentRepository:
    def __init__(self, project_path: str):
        self._p = project_path

    async def list(self) -> List[AgentRecord]:
        return project_ops.list_agents(self._p)

    async def get(self, name: str) -> Optional[AgentRecord]:
        safe_key(name)
        try:
            return project_ops.read_agent(self._p, name)
        except FileNotFoundError:
            return None

    async def put(self, item: AgentRecord) -> None:
        safe_key(item.name)
        project_ops.write_agent(self._p, AgentRecord(**item.model_dump()))

    async def delete(self, name: str) -> bool:
        safe_key(name)
        return project_ops.delete_agent(self._p, name)


class FileSquadRepository:
    """Crews as squads. Plain crews are written byte-identical to v1; ``roles`` is an extra key v1 ignores."""

    def __init__(self, project_path: str):
        self._p = project_path
        self._dir = os.path.join(project_path, "crews")

    async def list(self) -> List[SquadRecord]:
        results = []
        for fpath in glob.glob(os.path.join(self._dir, "*.yaml")):
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    results.append(SquadRecord(**(yaml.safe_load(f) or {})))
            except Exception as e:  # same skip-invalid behaviour as project_ops.list_crews
                project_ops.logger.warning(f"Skipping invalid crew file {fpath}: {e}")
        return results

    async def get(self, name: str) -> Optional[SquadRecord]:
        path = os.path.join(self._dir, f"{safe_key(name)}.yaml")
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return SquadRecord(**(yaml.safe_load(f) or {}))

    async def put(self, item: SquadRecord) -> None:
        key = safe_key(item.name)
        if not item.roles:
            project_ops.write_crew(self._p, CrewYAMLConfig(**item.model_dump(exclude={"roles"})))
            return
        _atomic_write(Path(self._dir) / f"{key}.yaml", yaml.safe_dump(item.model_dump()))

    async def delete(self, name: str) -> bool:
        safe_key(name)
        return project_ops.delete_crew(self._p, name)


class FileMissionRepository:
    def __init__(self, project_path: str):
        self._p = project_path

    async def list(self) -> List[MissionRecord]:
        return project_ops.list_missions(self._p)

    async def get(self, name: str) -> Optional[MissionRecord]:
        path = os.path.join(self._p, "missions", f"{safe_key(name)}.yaml")
        if not os.path.exists(path):
            return None
        return project_ops.read_mission(self._p, name)

    async def put(self, item: MissionRecord) -> None:
        safe_key(item.name)
        project_ops.write_mission(self._p, MissionRecord(**item.model_dump()))

    async def delete(self, name: str) -> bool:
        safe_key(name)
        return project_ops.delete_mission(self._p, name)


# ---------------------------------------------------------------------------
# 2.0 entities as JSON documents
# ---------------------------------------------------------------------------

class JsonDirRepository(Generic[M]):
    """One ``<key>.json`` per entity in a directory."""

    def __init__(self, directory: Path, model: Type[M]):
        self._dir = directory
        self._model = model

    def _path(self, name: str) -> Path:
        return self._dir / f"{safe_key(name)}.json"

    async def list(self) -> List[M]:
        if not self._dir.exists():
            return []
        return [self._model.model_validate_json(p.read_text(encoding="utf-8"))
                for p in sorted(self._dir.glob("*.json"))]

    async def get(self, name: str) -> Optional[M]:
        path = self._path(name)
        if not path.exists():
            return None
        return self._model.model_validate_json(path.read_text(encoding="utf-8"))

    async def put(self, item: M) -> None:
        _atomic_write(self._path(item.name), item.model_dump_json(indent=2))

    async def delete(self, name: str) -> bool:
        path = self._path(name)
        if not path.exists():
            return False
        path.unlink()
        return True


class FileToolRepository(JsonDirRepository[ToolRecord]):
    """
    Stored tools live in ``.agentos/tools/*.json`` and are never written to ``tools/``,
    because the v1 runtime imports every ``tools/*.py``. v1 tool files are listed
    read-only with ``origin="project"``.
    """

    def __init__(self, project_path: str):
        super().__init__(Path(project_path) / ".agentos" / "tools", ToolRecord)
        self._project_tools = Path(project_path) / "tools"

    def _project_tool(self, name: str) -> Optional[ToolRecord]:
        path = self._project_tools / f"{safe_key(name)}.py"
        if not path.exists():
            return None
        return ToolRecord(name=path.stem, code=path.read_text(encoding="utf-8"), origin="project")

    async def list(self) -> List[ToolRecord]:
        stored = await super().list()
        names = {entity_key(t.name) for t in stored}
        project = [self._project_tool(p.stem) for p in sorted(self._project_tools.glob("*.py"))
                   if entity_key(p.stem) not in names] if self._project_tools.exists() else []
        return stored + project

    async def get(self, name: str) -> Optional[ToolRecord]:
        return await super().get(name) or self._project_tool(name)

    async def put(self, item: ToolRecord) -> None:
        if item.origin != "stored" or self._project_tool(item.name) is not None:
            raise ReadOnlyEntityError(f"Tool '{item.name}' is a v1 project file (tools/*.py); edit it on disk")
        await super().put(item)

    async def delete(self, name: str) -> bool:
        if await super().get(name) is None and self._project_tool(name) is not None:
            raise ReadOnlyEntityError(f"Tool '{name}' is a v1 project file (tools/*.py); delete it on disk")
        return await super().delete(name)


class JsonFileMapRepository(Generic[M]):
    """All entities in a single JSON object file (used for the Standalone vault).

    Fail closed: a file that exists but is not a JSON object (empty, zero-filled, truncated) raises
    CorruptStoreError on every read AND write, so it is never silently replaced by a new empty map.
    With ``backup=True`` the previous good file is kept as ``<name>.bak`` before each write.
    """

    def __init__(self, path: Path, model: Type[M], private: bool = False, backup: bool = False):
        self._path = path
        self._model = model
        self._private = private
        self._backup = backup

    @property
    def path(self) -> Path:
        return self._path

    @staticmethod
    def parse(raw: bytes) -> Dict[str, Any]:
        """The map in ``raw``; raises ValueError when it is not a JSON object."""
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("top level is not a JSON object")
        return data

    @classmethod
    def _is_good(cls, raw: bytes) -> bool:
        try:
            cls.parse(raw)
            return True
        except (ValueError, UnicodeDecodeError):
            return False

    def _load(self) -> Dict[str, Any]:
        if not self._path.exists():
            return {}
        raw = self._path.read_bytes()
        try:
            return self.parse(raw)
        except (ValueError, UnicodeDecodeError) as e:
            bak = self._path.with_name(self._path.name + ".bak")
            raise CorruptStoreError(
                f"{self._path} exists but cannot be read ({len(raw)} bytes, not a JSON object: it may be "
                f"truncated or zero-filled). AgentOS will not overwrite it. "
                f"A previous good copy may exist at {bak}. Restore it or move the damaged file aside."
            ) from e

    def _save(self, data: Dict[str, Any]) -> None:
        atomic_write_text(
            self._path, json.dumps(data, indent=2, sort_keys=True),
            private=self._private, backup=self._backup, is_good=self._is_good,
        )

    async def list(self) -> List[M]:
        return [self._model.model_validate(v) for _, v in sorted(self._load().items())]

    async def get(self, name: str) -> Optional[M]:
        raw = self._load().get(safe_key(name))
        return self._model.model_validate(raw) if raw is not None else None

    async def put(self, item: M) -> None:
        data = self._load()
        data[safe_key(item.name)] = item.model_dump(mode="json")
        self._save(data)

    async def delete(self, name: str) -> bool:
        data = self._load()
        if data.pop(safe_key(name), None) is None:
            return False
        self._save(data)
        return True


# ---------------------------------------------------------------------------
# Runs, events, checkpoints
# ---------------------------------------------------------------------------

class FileRunRepository:
    def __init__(self, project_path: str):
        self._dir = Path(project_path) / ".agentos" / "runs"
        self._idempotency_dir = Path(project_path) / ".agentos" / "run_idempotency"

    def _path(self, run_id: str) -> Path:
        if not _SAFE_KEY.fullmatch(run_id):
            raise ValueError(f"Invalid run id: {run_id!r}")
        return self._dir / f"{run_id}.json"

    async def put(self, run: RunRecord) -> None:
        if run.idempotency_key:
            self._idempotency_dir.mkdir(parents=True, exist_ok=True)
            safe_idemp = re.sub(r"[^A-Za-z0-9_.\-]", "_", run.idempotency_key)
            idem_path = self._idempotency_dir / f"{safe_idemp}.json"
            if idem_path.exists():
                existing_id = idem_path.read_text(encoding="utf-8").strip()
                if existing_id != run.run_id:
                    raise DuplicateIdempotencyKeyError(
                        f"Run with idempotency_key {run.idempotency_key!r} already exists (run_id={existing_id})"
                    )
            else:
                _atomic_write(idem_path, run.run_id)
        _atomic_write(self._path(run.run_id), run.model_dump_json(indent=2))

    async def get(self, run_id: str) -> Optional[RunRecord]:
        path = self._path(run_id)
        return RunRecord.model_validate_json(path.read_text(encoding="utf-8")) if path.exists() else None

    async def list(self, limit: int = 100) -> List[RunRecord]:
        if not self._dir.exists():
            return []
        runs = [RunRecord.model_validate_json(p.read_text(encoding="utf-8")) for p in self._dir.glob("*.json")]
        runs.sort(key=lambda r: r.created_at, reverse=True)
        return runs[:limit]

    async def delete(self, run_id: str) -> bool:
        path = self._path(run_id)
        existed = path.exists()
        if existed:
            path.unlink()
        if self._idempotency_dir.exists():
            for ip in self._idempotency_dir.glob("*.json"):
                try:
                    if ip.read_text(encoding="utf-8").strip() == run_id:
                        ip.unlink()
                except OSError:
                    pass
        return existed


class FileEventRepository:
    def __init__(self, project_path: str):
        self._dir = Path(project_path) / ".agentos" / "events"
        self._locks: Dict[str, asyncio.Lock] = {}
        self._fencing_checker = None

    def _path(self, run_id: str) -> Path:
        if not _SAFE_KEY.fullmatch(run_id):
            raise ValueError(f"Invalid run id: {run_id!r}")
        return self._dir / f"{run_id}.jsonl"

    def _read(self, run_id: str) -> List[EventRecord]:
        path = self._path(run_id)
        if not path.exists():
            return []
        with open(path, "r", encoding="utf-8") as f:
            return [EventRecord.model_validate_json(line) for line in f if line.strip()]

    async def append(
        self,
        run_id: str,
        type: str,
        data: Optional[Dict[str, Any]] = None,
        lease_id: Optional[str] = None,
    ) -> EventRecord:
        if self._fencing_checker is not None and not self._fencing_checker(run_id, lease_id):
            raise FencingTokenError(f"Lease {lease_id!r} expired or superseded for run {run_id!r}")
        lock = self._locks.setdefault(run_id, asyncio.Lock())
        async with lock:
            events = self._read(run_id)
            event = EventRecord(run_id=run_id, seq=len(events) + 1, type=type, data=data or {}, lease_id=lease_id)
            self._dir.mkdir(parents=True, exist_ok=True)
            with open(self._path(run_id), "a", encoding="utf-8") as f:
                f.write(event.model_dump_json() + "\n")
            return event

    async def list(self, run_id: str, after_seq: int = 0) -> List[EventRecord]:
        return [e for e in self._read(run_id) if e.seq > after_seq]

    async def replace_run_events(self, run_id: str, events: List[EventRecord]) -> None:
        """Atomically replace stored events for ``run_id`` (retention / erasure redaction)."""
        lock = self._locks.setdefault(run_id, asyncio.Lock())
        async with lock:
            path = self._path(run_id)
            if not events:
                if path.exists():
                    path.unlink()
                return
            payload = "".join(e.model_dump_json() + "\n" for e in events)
            _atomic_write(path, payload)

    async def delete_run(self, run_id: str) -> int:
        lock = self._locks.setdefault(run_id, asyncio.Lock())
        async with lock:
            path = self._path(run_id)
            if not path.exists():
                return 0
            count = len(self._read(run_id))
            path.unlink()
            return count


class FileFlowRepository:
    """
    File-backed repository for versioned flows.
    Layout: <project>/.agentos/flows/<flow_id>/
      draft.json
      v1.json, v2.json, ...
    """

    def __init__(self, project_path: str):
        self._dir = Path(project_path) / ".agentos" / "flows"

    def _flow_dir(self, flow_id: str) -> Path:
        key = safe_key(flow_id)
        d = self._dir / key
        d.mkdir(parents=True, exist_ok=True)
        return d

    async def get_draft(self, flow_id: str) -> Optional[FlowRecord]:
        key = safe_key(flow_id)
        path = self._dir / key / "draft.json"
        if not path.exists():
            return None
        return FlowRecord.model_validate_json(path.read_text(encoding="utf-8"))

    async def put_draft(self, flow: FlowRecord) -> None:
        from agentos.engine.flows.models import FlowDefinition

        # Structural validation (DAG + bounded loops + node specs)
        FlowDefinition(
            id=flow.id,
            name=flow.name,
            entrypoint=flow.entrypoint,
            nodes=flow.nodes,
            edges=flow.edges,
            loops=flow.loops,
        )
        flow_dir = self._flow_dir(flow.id)
        flow_copy = flow.model_copy(update={"updated_at": utcnow()})
        _atomic_write(flow_dir / "draft.json", flow_copy.model_dump_json(indent=2))

    async def get_version(self, flow_id: str, version: int) -> Optional[FlowRecord]:
        key = safe_key(flow_id)
        path = self._dir / key / f"v{version}.json"
        if not path.exists():
            return None
        return FlowRecord.model_validate_json(path.read_text(encoding="utf-8"))

    async def list_versions(self, flow_id: str) -> List[FlowRecord]:
        key = safe_key(flow_id)
        flow_dir = self._dir / key
        if not flow_dir.exists():
            return []
        versions: List[tuple[int, Path]] = []
        for p in flow_dir.glob("v*.json"):
            num_str = p.stem[1:]
            if num_str.isdigit():
                versions.append((int(num_str), p))
        versions.sort(key=lambda x: x[0])
        return [FlowRecord.model_validate_json(p.read_text(encoding="utf-8")) for _, p in versions]

    async def list_flows(self) -> List[FlowRecord]:
        if not self._dir.exists():
            return []
        results: List[FlowRecord] = []
        for subdir in sorted(self._dir.iterdir()):
            if not subdir.is_dir():
                continue
            draft = await self.get_draft(subdir.name)
            if draft is not None:
                results.append(draft)
            else:
                versions = await self.list_versions(subdir.name)
                if versions:
                    results.append(versions[-1])
        return results

    async def publish(
        self, flow_id: str, content_sha256: str, policy_hash: str, analysis: Optional[Dict[str, Any]] = None,
        published_by: Optional[str] = None, change_note: Optional[str] = None,
    ) -> FlowRecord:
        draft = await self.get_draft(flow_id)
        if draft is None:
            raise ValueError(f"Flow {flow_id!r} draft not found")

        flow_dir = self._flow_dir(flow_id)
        # Requirement 4: Atomic version assignment via exclusive file creation
        existing_versions = [
            int(p.stem[1:]) for p in flow_dir.glob("v*.json") if p.stem[1:].isdigit()
        ]
        v = max(existing_versions, default=0) + 1
        while True:
            target_path = flow_dir / f"v{v}.json"
            try:
                fd = os.open(str(target_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                break
            except FileExistsError:
                v += 1

        published = FlowRecord(
            id=draft.id,
            name=draft.name,
            status="published",
            version=v,
            entrypoint=draft.entrypoint,
            nodes=draft.nodes,
            edges=draft.edges,
            loops=draft.loops,
            content_sha256=content_sha256,
            policy_hash=policy_hash,
            analysis=analysis,
            published_by=published_by,
            change_note=change_note,
            created_at=draft.created_at,
            updated_at=utcnow(),
            published_at=utcnow(),
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(published.model_dump_json(indent=2))

        # Update draft version field
        draft_updated = draft.model_copy(update={"version": v, "updated_at": utcnow()})
        _atomic_write(flow_dir / "draft.json", draft_updated.model_dump_json(indent=2))
        return published

    async def delete_flow(self, flow_id: str) -> bool:
        key = safe_key(flow_id)
        flow_dir = self._dir / key
        if not flow_dir.exists():
            return False
        # Requirement 7: Deletion guard: flow with published versions CANNOT be deleted
        published = list(flow_dir.glob("v*.json"))
        if published:
            raise ValueError(f"Cannot delete flow {flow_id!r}: published versions exist")
        import shutil
        shutil.rmtree(flow_dir)
        return True

    async def archive_flow(self, flow_id: str) -> FlowRecord:
        draft = await self.get_draft(flow_id)
        if draft is None:
            raise ValueError(f"Flow {flow_id!r} not found")
        archived = draft.model_copy(update={"status": "archived", "updated_at": utcnow()})
        flow_dir = self._flow_dir(flow_id)
        _atomic_write(flow_dir / "draft.json", archived.model_dump_json(indent=2))
        return archived


class FileCheckpointRepository:
    """
    Async wrapper over the v1 SQLiteCheckpointStore (same db file the v1 runtime uses).
    The db is opened on first use, so reading a project never creates files in it.
    """

    def __init__(self, project_path: str):
        self._db_path = os.path.join(project_path, "checkpoints", "run_history.db")
        self._store_instance: Optional[SQLiteCheckpointStore] = None

    @property
    def _store(self) -> SQLiteCheckpointStore:
        if self._store_instance is None:
            self._store_instance = SQLiteCheckpointStore(self._db_path)
        return self._store_instance

    async def save_checkpoint(self, mission_id: str, task_index: int, state: Dict[str, Any]) -> None:
        await asyncio.to_thread(self._store.save_checkpoint, mission_id, task_index, dict(state))

    async def load_latest_checkpoint(self, mission_id: str) -> Optional[Dict[str, Any]]:
        return await asyncio.to_thread(self._store.load_latest_checkpoint, mission_id)

    async def list_runs(self, mission_id: Optional[str] = None) -> List[Dict[str, Any]]:
        return await asyncio.to_thread(self._store.list_runs, mission_id)

    async def mark_complete(self, mission_id: str) -> None:
        await asyncio.to_thread(self._store.mark_complete, mission_id)

    async def delete_run(self, mission_id: str) -> int:
        if not os.path.exists(self._db_path):
            return 0
        return await asyncio.to_thread(self._store.delete_run, mission_id)


class FileSettingsRepository:
    """``agentos.config.yaml`` exposed as the single "project" settings record."""

    def __init__(self, project_path: str):
        self._p = project_path
        self._path = Path(project_path) / "agentos.config.yaml"

    async def list(self) -> List[ProjectSettingsRecord]:
        record = await self.get(PROJECT_SETTINGS)
        return [record] if record else []

    async def get(self, name: str) -> Optional[ProjectSettingsRecord]:
        if entity_key(name) != PROJECT_SETTINGS or not self._path.exists():
            return None
        return ProjectSettingsRecord(**project_ops.load_project_config(self._p).model_dump())

    async def put(self, item: ProjectSettingsRecord) -> None:
        # File names are the files themselves here, so v1_file_names is not persisted.
        _atomic_write(self._path, yaml.safe_dump(item.model_dump(exclude={"name", "v1_file_names"})))

    async def delete(self, name: str) -> bool:
        raise ReadOnlyEntityError("agentos.config.yaml defines the project; delete the project directory instead")


class FileWebhookRepository:
    def __init__(self, project_path: str):
        self._dir = Path(project_path) / ".agentos" / "webhooks"

    def _path(self, webhook_id: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", webhook_id)
        return self._dir / f"{safe}.json"

    async def list(self) -> List[WebhookRecord]:
        if not self._dir.exists():
            return []
        hooks = [WebhookRecord.model_validate_json(p.read_text(encoding="utf-8")) for p in self._dir.glob("*.json")]
        hooks.sort(key=lambda h: h.created_at, reverse=True)
        return hooks

    async def get(self, webhook_id: str) -> Optional[WebhookRecord]:
        p = self._path(webhook_id)
        return WebhookRecord.model_validate_json(p.read_text(encoding="utf-8")) if p.exists() else None

    async def get_by_path_hash(self, secret_path_hash: str) -> Optional[WebhookRecord]:
        hooks = await self.list()
        for h in hooks:
            if h.secret_path_hash == secret_path_hash:
                return h
        return None

    async def put(self, webhook: WebhookRecord) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(self._path(webhook.webhook_id), webhook.model_dump_json(indent=2))

    async def delete(self, webhook_id: str) -> bool:
        p = self._path(webhook_id)
        if p.exists():
            p.unlink()
            return True
        return False


class FileScheduleRepository:
    def __init__(self, project_path: str):
        self._dir = Path(project_path) / ".agentos" / "schedules"

    def _path(self, schedule_id: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", schedule_id)
        return self._dir / f"{safe}.json"

    async def list(self) -> List[ScheduleRecord]:
        if not self._dir.exists():
            return []
        scheds = [ScheduleRecord.model_validate_json(p.read_text(encoding="utf-8")) for p in self._dir.glob("*.json")]
        scheds.sort(key=lambda s: s.created_at, reverse=True)
        return scheds

    async def get(self, schedule_id: str) -> Optional[ScheduleRecord]:
        p = self._path(schedule_id)
        return ScheduleRecord.model_validate_json(p.read_text(encoding="utf-8")) if p.exists() else None

    async def put(self, schedule: ScheduleRecord) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(self._path(schedule.schedule_id), schedule.model_dump_json(indent=2))

    async def delete(self, schedule_id: str) -> bool:
        p = self._path(schedule_id)
        if p.exists():
            p.unlink()
            return True
        return False


def default_vault_path() -> Path:
    from agentos.security.home_guard import checked

    return checked(Path(os.environ.get("AGENTOS_VAULT_PATH") or Path.home() / ".agentos" / "vault.json"), "vault file")


def _file_deployments(project_path: str) -> Any:
    from agentos.storage.file.deployments import FileDeploymentRepository

    return FileDeploymentRepository(project_path)


def _file_system_settings(project_path: str) -> Any:
    from agentos.storage.file.system_settings import FileSystemSettingsRepository

    return FileSystemSettingsRepository(project_path)


WORKSPACE_MARKER = "workspace.json"  # <root>/.agentos/workspace.json = {"workspace_id": id}


def workspaces_base(project_path: str) -> Path:
    """<project>/.agentos/workspaces (owner decision 2026-12-09)."""
    return Path(os.path.abspath(project_path)) / ".agentos" / "workspaces"


def workspace_root(project_path: str, workspace_id: str) -> str:
    """6.5: the folder holding one workspace's data. ``default`` is the project folder itself (today's layout);
    any other workspace is ``<project>/.agentos/workspaces/<id>``, checked to stay inside that folder."""
    from agentos.security.workspaces.ids import DEFAULT_WORKSPACE, validate_workspace_id

    validate_workspace_id(workspace_id)
    project_path = os.path.abspath(project_path)
    if workspace_id == DEFAULT_WORKSPACE:
        return project_path
    base = workspaces_base(project_path)
    root = (base / workspace_id).resolve()
    if root.parent != base.resolve():
        raise ValueError(f"workspace folder escapes {base}: {workspace_id!r}")
    return str(root)


def workspace_vault_path(base_vault: Path, workspace_id: str) -> Path:
    """``default`` keeps the vault file it has; other workspaces get ``<vault dir>/workspaces/<id>/<vault name>``."""
    from agentos.security.workspaces.ids import DEFAULT_WORKSPACE, validate_workspace_id

    validate_workspace_id(workspace_id)
    if workspace_id == DEFAULT_WORKSPACE:
        return base_vault
    return base_vault.parent / "workspaces" / workspace_id / base_vault.name


def _check_marker(root: str, workspace_id: str, create: bool) -> None:
    """The workspace marker of a root; a root carrying another workspace's marker is refused."""
    from agentos.security.workspaces.context import CrossWorkspaceError

    marker = Path(root) / ".agentos" / WORKSPACE_MARKER
    if marker.exists():
        try:
            found = json.loads(marker.read_text(encoding="utf-8")).get("workspace_id")
        except ValueError as e:
            raise CorruptStoreError(f"workspace marker {marker} cannot be parsed") from e
        if found != workspace_id:
            raise CrossWorkspaceError(f"folder {root} belongs to workspace {found!r}, not {workspace_id!r}")
    elif create:
        _atomic_write(marker, json.dumps({"workspace_id": workspace_id}))


def open_file_storage(project_path: str, vault_path: Optional[str] = None, workspace_id: str = "default") -> Storage:
    """A Storage bound to one workspace (v1-compatible entry point: ``default`` unless another is named).

    ``project_path`` is always the project folder; the workspace's own folder is derived from it, so a caller cannot
    point a workspace at another workspace's data."""
    from agentos.security.home_guard import check_path
    from agentos.storage.ports import SystemHandle
    from agentos.security.workspaces.ids import DEFAULT_WORKSPACE

    project_path = os.path.abspath(project_path)
    check_path(project_path, "project folder")  # 3.5 (0a): refused inside the real ~/.agentos when the guard is on
    if vault_path:
        check_path(vault_path, "vault file")
    system_settings = _file_system_settings(project_path)  # instance-wide: always the project folder
    root = workspace_root(project_path, workspace_id)
    _check_marker(root, workspace_id, create=workspace_id != DEFAULT_WORKSPACE)
    base_vault = Path(vault_path) if vault_path else default_vault_path()
    storage = _open_file_root(root, workspace_vault_path(base_vault, workspace_id), system_settings)
    storage.workspace_id = workspace_id
    storage.system = SystemHandle(backend="file", location=project_path)
    return storage


def _open_file_root(project_path: str, vault_file: Path, system_settings: Any) -> Storage:
    meta = Path(project_path) / ".agentos"
    vault_path = str(vault_file)
    return Storage(
        backend="file",
        agents=FileAgentRepository(project_path),
        squads=FileSquadRepository(project_path),
        missions=FileMissionRepository(project_path),
        tools=FileToolRepository(project_path),
        mcp_servers=JsonDirRepository(meta / "mcp_servers", MCPServerRecord),
        provider_configs=JsonDirRepository(meta / "providers", ProviderConfigRecord),
        credentials=JsonFileMapRepository(Path(vault_path), EncryptedSecretRecord, private=True, backup=True),
        runs=FileRunRepository(project_path),
        checkpoints=FileCheckpointRepository(project_path),
        events=FileEventRepository(project_path),
        flows=FileFlowRepository(project_path),
        webhooks=FileWebhookRepository(project_path),
        schedules=FileScheduleRepository(project_path),
        settings=FileSettingsRepository(project_path),
        deployments=_file_deployments(project_path),
        system_settings=system_settings,
        location=project_path,
    )
