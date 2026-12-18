"""Pydantic models for Milestone 6.3 compliance, data map, retention, and erasure."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


DEFAULT_RUN_DATA_DAYS = 90
DEFAULT_RUNS_DAYS = 90
DEFAULT_INBOX_DAYS = 90
DEFAULT_BACKUPS_DAYS = 90


class RetentionPolicy(BaseModel):
    """Retention periods in days (None = retain indefinitely)."""

    model_config = ConfigDict(extra="forbid")

    runs_days: Optional[int] = Field(default=DEFAULT_RUNS_DAYS, ge=1, le=36500)
    run_data_days: Optional[int] = Field(default=DEFAULT_RUN_DATA_DAYS, ge=1, le=36500)
    kb_documents_days: Optional[int] = Field(default=None, ge=1, le=36500)
    inbox_messages_days: Optional[int] = Field(default=DEFAULT_INBOX_DAYS, ge=1, le=36500)
    backups_days: Optional[int] = Field(default=DEFAULT_BACKUPS_DAYS, ge=1, le=36500)


class FlowRetentionOverride(BaseModel):
    """Per-flow retention overrides (None = inherit global policy)."""

    model_config = ConfigDict(extra="forbid")

    runs_days: Optional[int] = Field(default=None, ge=1, le=36500)
    run_data_days: Optional[int] = Field(default=None, ge=1, le=36500)
    kb_documents_days: Optional[int] = Field(default=None, ge=1, le=36500)
    inbox_messages_days: Optional[int] = Field(default=None, ge=1, le=36500)


class RetentionSettings(BaseModel):
    """Global + per-flow data retention configuration."""

    model_config = ConfigDict(extra="forbid")

    id: Literal["global"] = "global"
    enabled: bool = True
    sweep_interval_seconds: int = Field(default=3600, ge=60, le=86400)
    global_policy: RetentionPolicy = Field(default_factory=RetentionPolicy)
    per_flow: Dict[str, FlowRetentionOverride] = Field(default_factory=dict)
    last_sweep_at: Optional[float] = None
    updated_at: float = Field(default_factory=time.time)
    updated_by: Optional[str] = None


class RetentionSweepResult(BaseModel):
    """Summary of one retention sweep run (metadata only)."""

    ran_at: str
    runs_deleted: int = 0
    run_data_purged: int = 0
    inbox_purged: int = 0
    kb_documents_deleted: int = 0
    total_affected: int = 0
    audit_seq: Optional[int] = None


class BackupRecord(BaseModel):
    """Metadata record of a backup archive creation."""

    id: str
    created_at: str
    backend: str
    schema_version: int = 0
    file_count: int = 0
    encrypted: bool = False
    includes_master_key: bool = False
    archive_name: str = ""
    actor: str = "cli"


class DataMapEntry(BaseModel):
    """One data-to-destination mapping row extracted from a published flow."""

    flow_id: str
    flow_name: str = ""
    version: int
    environment: str = "published"
    in_production: bool = False
    sink_node_id: str
    sink_type: str
    side_effect: str
    destination: str
    data_sources: List[str] = Field(default_factory=list)
    label_integrity: str
    label_confidentiality: str
    label_sources: List[str] = Field(default_factory=list)
    pii_types: List[str] = Field(default_factory=list)
    pii_note: Optional[str] = None
    models: List[Dict[str, str]] = Field(default_factory=list)
    approval_required: bool = False
    approvals: List[Dict[str, Any]] = Field(default_factory=list)
    declassifiers: List[Dict[str, str]] = Field(default_factory=list)


class FlowDataMap(BaseModel):
    """Per-flow data map summary."""

    flow_id: str
    flow_name: str = ""
    version: int
    environment: str = "published"
    in_production: bool = False
    published_at: Optional[str] = None
    published_by: Optional[str] = None
    data_sources: List[Dict[str, Any]] = Field(default_factory=list)
    entries: List[DataMapEntry] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


class OrgDataMap(BaseModel):
    """Org-wide data map across all published flows."""

    generated_at: str
    flow_count: int = 0
    entry_count: int = 0
    flows: List[FlowDataMap] = Field(default_factory=list)
    entries: List[DataMapEntry] = Field(default_factory=list)


class ErasureMatch(BaseModel):
    """One discovered occurrence of a subject identifier (metadata only, no raw secret/identifier echoed)."""

    store: Literal["runs", "inbox", "kb", "pack_data"]
    record_type: str
    record_id: str
    flow_id: Optional[str] = None
    kb_id: Optional[str] = None
    location: str
    action: Literal["delete", "redact"]
    match_count: int = 1


class ErasurePreview(BaseModel):
    """Preview of all stores where an identifier appears before confirming erasure."""

    identifier_sha256: str
    total_matches: int = 0
    by_store: Dict[str, int] = Field(default_factory=dict)
    matches: List[ErasureMatch] = Field(default_factory=list)
    # 6.2 PII tokens whose stored value matches the identifier (found in events/outputs as tokens), and token
    # records that could not be decrypted with the current key (so could not be checked)
    pii_tokens_matched: int = 0
    pii_tokens_unreadable: int = 0
    backup_notice: str = (
        "Existing backup archives are immutable snapshots and still contain previously backed-up data "
        "until those backup files expire under your backup retention policy."
    )


class ErasureResult(BaseModel):
    """Result of an executed erasure request (never includes the raw identifier)."""

    identifier_sha256: str
    items_erased: int = 0
    by_store: Dict[str, int] = Field(default_factory=dict)
    audit_seq: Optional[int] = None
    audit_message: str = ""
    pii_tokens_deleted: int = 0  # PII token vault records deleted (their tokens can no longer be resolved)
    backup_notice: str = (
        "Existing backup archives still contain historical snapshots of the data and expire by retention."
    )


class ComplianceReportData(BaseModel):
    """Structured local compliance evidence report (never a certification)."""

    disclaimer: str
    period: Dict[str, Any]
    flows_in_production: List[Dict[str, Any]] = Field(default_factory=list)
    approvals: List[Dict[str, Any]] = Field(default_factory=list)
    blocked_attempts_by_rule: List[Dict[str, Any]] = Field(default_factory=list)
    blocked_attempts_total: int = 0
    policy_and_rule_changes: List[Dict[str, Any]] = Field(default_factory=list)
    company_rule_note: str = ""
    user_and_role_changes: List[Dict[str, Any]] = Field(default_factory=list)
    user_inventory: List[Dict[str, Any]] = Field(default_factory=list)
    audit_verification: Dict[str, Any] = Field(default_factory=dict)
    backups_done: List[Dict[str, Any]] = Field(default_factory=list)
    security_settings_snapshot: Dict[str, Any] = Field(default_factory=dict)
    retention_summary: Dict[str, Any] = Field(default_factory=dict)
    erasure_summary: Dict[str, Any] = Field(default_factory=dict)
    data_map_summary: Dict[str, Any] = Field(default_factory=dict)
    frameworks: Dict[str, Any] = Field(default_factory=dict)
