"""5.3 (D2): .agentpack v2 manifest, canonical bytes, building and loading a pack.

A v2 pack is a zip with ``manifest.json`` (schema ``agentpack/2``), an optional ``signature.json`` and the files
the manifest lists, each with its sha256 and size. ``load_pack`` runs the safe reader (D3/D4), then refuses any file
that is not listed, any listed file that is missing and any hash mismatch, before any content is used.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from agentos.packs.reader import Limits, PackReadError, check_name, read_zip

SCHEMA = "agentpack/2"
MANIFEST = "manifest.json"
SIGNATURE = "signature.json"
_SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

ProposalKind = Literal["allowlist", "slack_channel", "internal_domain", "http_allowlist", "trusted_tool"]
CAPABILITIES = ("tool-calling", "local-only ok", "local-only", "json-output", "long-context")


def semver_key(v: str) -> tuple:
    m = _SEMVER.match(v or "")
    if not m:
        raise ValueError(f"not a semantic version: {v!r}")
    pre = m.group(4)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, pre or "")


def agentos_version_key(v: str) -> tuple:
    """2.0.0a1 -> (2, 0, 0): pre-release tags of AgentOS itself do not block a pack that needs 2.0.0."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


class FileEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0)


class PolicyProposal(BaseModel):
    """What the pack would like an admin to allow. Inert until an admin approves this exact item (D5)."""
    model_config = ConfigDict(extra="forbid")
    kind: ProposalKind
    value: str = Field(min_length=1, max_length=253)
    list: Optional[str] = Field(default=None, max_length=64)  # allowlist name (kind=allowlist)
    internal: bool = False  # slack_channel: the pack proposes the channel as internal
    reason: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _check(self) -> "PolicyProposal":
        if self.kind == "allowlist" and not (self.list and _NAME.match(self.list)):
            raise ValueError("an allowlist proposal needs a valid 'list' name")
        return self

    def key(self) -> str:
        """Stable identity of the proposal (used to keep an identical approved item approved on upgrade)."""
        lst = self.list or ""
        flag = "internal" if self.internal else ""
        return f"{self.kind}|{lst}|{self.value.strip().lower()}|{flag}"


class RequiredSecret(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,128}$")
    description: str = Field(default="", max_length=500)


class RequiredConnection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: str = Field(pattern=r"^[a-z0-9_-]{1,32}$")
    scopes: list[str] = Field(default_factory=list, max_length=20)
    description: str = Field(default="", max_length=500)


class ModelRequirement(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flow: str
    node: str
    capabilities: list[str] = Field(default_factory=list)

    @field_validator("capabilities")
    @classmethod
    def _caps(cls, v: list[str]) -> list[str]:
        bad = [c for c in v if c not in CAPABILITIES]
        if bad:
            raise ValueError(f"unknown model capabilities {bad} (known: {list(CAPABILITIES)})")
        return sorted(set(v))


class MCPServerSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    transport: Literal["stdio", "sse", "http"] = "stdio"
    command: Optional[str] = Field(default=None, max_length=512)
    args: list[str] = Field(default_factory=list, max_length=50)
    url: Optional[str] = Field(default=None, max_length=2048)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")  # pin of the server binary / package the admin must verify

    def key(self) -> str:
        return json.dumps(self.model_dump(), sort_keys=True)


class ManifestV2(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_: Literal["agentpack/2"] = Field(default=SCHEMA, alias="schema")
    id: str
    name: str = Field(min_length=1, max_length=200)
    version: str
    publisher: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    license: str = Field(default="UNLICENSED", max_length=100)
    min_agentos_version: str = "2.0.0"
    flows: list[str] = Field(default_factory=list)
    templates: list[str] = Field(default_factory=list)
    kb_docs: list[str] = Field(default_factory=list)
    flowtests: list[str] = Field(default_factory=list)
    policy_proposals: list[PolicyProposal] = Field(default_factory=list)
    required_secrets: list[RequiredSecret] = Field(default_factory=list)
    required_connections: list[RequiredConnection] = Field(default_factory=list)
    model_requirements: list[ModelRequirement] = Field(default_factory=list)
    mcp_servers: list[MCPServerSpec] = Field(default_factory=list)
    files: dict[str, FileEntry] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("pack id must be 1-64 lower-case letters, digits, '-' or '_'")
        return v

    @field_validator("version", "min_agentos_version")
    @classmethod
    def _semver(cls, v: str) -> str:
        semver_key(v)
        return v

    @model_validator(mode="after")
    def _refs(self) -> "ManifestV2":
        for name in self.files:
            check_name(name)
            if name in (MANIFEST, SIGNATURE):
                raise ValueError(f"{name} cannot be listed in files")
        for group in ("flows", "templates", "kb_docs", "flowtests"):
            for p in getattr(self, group):
                if p not in self.files:
                    raise ValueError(f"{group} entry {p!r} is not listed in files")
        return self

    def canonical(self) -> bytes:
        return canonical_bytes(self.model_dump(mode="json", by_alias=True))


def canonical_bytes(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class LoadedPack:
    manifest: ManifestV2
    manifest_bytes: bytes  # canonical bytes the signature covers
    files: dict[str, bytes]
    signature: Optional[dict[str, Any]] = None
    sha256: str = ""  # of the whole archive (identity of this upload)
    warnings: list[str] = field(default_factory=list)

    def text(self, path: str) -> str:
        return self.files[path].decode("utf-8")

    def json(self, path: str) -> Any:
        return json.loads(self.files[path].decode("utf-8"))


def build_pack_bytes(manifest: dict[str, Any] | ManifestV2, files: dict[str, bytes],
                     signature: Optional[dict[str, Any]] = None) -> bytes:
    """Zip ``files`` with a manifest whose ``files`` map is (re)computed from them. Deterministic order."""
    doc = manifest.model_dump(mode="json", by_alias=True) if isinstance(manifest, ManifestV2) else dict(manifest)
    doc["files"] = {p: {"sha256": sha256_hex(b), "size": len(b)} for p, b in sorted(files.items())}
    m = ManifestV2.model_validate(doc)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(MANIFEST, m.canonical())
        for p, b in sorted(files.items()):
            zf.writestr(p, b)
        if signature is not None:
            zf.writestr(SIGNATURE, canonical_bytes(signature))
    return buf.getvalue()


def is_v1_manifest(doc: Any) -> bool:
    return isinstance(doc, dict) and "schema" not in doc and "contents" in doc


def load_pack(data: bytes, *, limits: Optional[Limits] = None, agentos_version: Optional[str] = None) -> LoadedPack:
    """D3 safe read + D2 manifest/hash checks. Raises PackReadError with a specific code."""
    res = read_zip(data, limits=limits)
    files = dict(res.files)
    raw_manifest = files.pop(MANIFEST, None)
    if raw_manifest is None:
        raise PackReadError("missing_manifest", "manifest.json is missing")
    raw_sig = files.pop(SIGNATURE, None)
    try:
        doc = json.loads(raw_manifest.decode("utf-8"))
    except ValueError:
        raise PackReadError("bad_manifest", "manifest.json is not valid JSON") from None
    if is_v1_manifest(doc):
        raise PackReadError("v1_pack", "this is a v1 .agentpack (read-only: use `agentos pack inspect`)")
    try:
        manifest = ManifestV2.model_validate(doc)
    except ValidationError as e:
        first = e.errors()[0]
        loc = ".".join(str(x) for x in first.get("loc", ()))
        raise PackReadError("bad_manifest", f"{loc}: {first.get('msg')}") from None
    listed = set(manifest.files)
    present = set(files)
    extra = sorted(present - listed)
    if extra:
        raise PackReadError("unlisted_file", f"{extra[0]!r} is in the archive but not in the manifest")
    missing = sorted(listed - present)
    if missing:
        raise PackReadError("missing_file", f"{missing[0]!r} is listed in the manifest but missing")
    for p, entry in manifest.files.items():
        b = files[p]
        if len(b) != entry.size or sha256_hex(b) != entry.sha256:
            raise PackReadError("hash_mismatch", f"{p!r} does not match its manifest hash")
    sig = None
    if raw_sig is not None:
        try:
            sig = json.loads(raw_sig.decode("utf-8"))
        except ValueError:
            sig = {"_unparseable": True}
    lp = LoadedPack(manifest=manifest, manifest_bytes=manifest.canonical(), files=files, signature=sig,
                    sha256=sha256_hex(data))
    if agentos_version is not None and agentos_version_key(agentos_version) < semver_key(
            manifest.min_agentos_version)[:3]:
        raise PackReadError("agentos_too_old", f"pack needs AgentOS >= {manifest.min_agentos_version}")
    for p in manifest.flows + manifest.flowtests:
        try:
            lp.json(p)
        except ValueError:
            raise PackReadError("bad_json", f"{p!r} is not valid JSON") from None
    check_secret_names(lp)
    return lp


def check_secret_names(lp: LoadedPack) -> None:
    """F1: a pack never names a secret AgentOS itself uses, and its flows use only the secrets it declares."""
    from agentos.packs.analysis import vault_refs
    from agentos.security.reserved_secrets import reserved_reason

    declared = {s.name for s in lp.manifest.required_secrets}
    for name in sorted(declared):
        why = reserved_reason(name)
        if why is not None:
            raise PackReadError("reserved_secret", f"required secret {name!r} is reserved for AgentOS ({why}); "
                                                   "a pack must use its own secret name")
    for p in lp.manifest.flows:
        for name in sorted(vault_refs(lp.json(p))):
            why = reserved_reason(name)
            if why is not None:
                raise PackReadError("reserved_secret", f"{p!r} uses vault secret {name!r}, reserved for AgentOS ({why})")
            if name not in declared:
                raise PackReadError("undeclared_secret", f"{p!r} uses vault secret {name!r}, which the pack does not "
                                                         "list in required_secrets")
