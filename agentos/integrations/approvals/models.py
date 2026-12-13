"""5.2 records (docs/evidence/5.2.md D2, D3, D5, D6, D10). Nothing here holds a secret: references are stored as
sha256 only, Slack tokens / signing secrets live in the vault."""

from __future__ import annotations

import re
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

EXPIRY_DEFAULT_MIN = 1440
EXPIRY_MIN_MIN = 5
EXPIRY_MAX_MIN = 43200
SLACK_ID_RE = re.compile(r"^[A-Z0-9]{2,32}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


class ApproverRule(BaseModel):
    """Who may decide this flow's approvals. Both empty = any user whose role has ``approve`` (pre-5.2)."""
    model_config = ConfigDict(extra="forbid")
    users: list[str] = Field(default_factory=list, max_length=200)
    roles: list[Literal["approver", "admin"]] = Field(default_factory=list)

    def allows(self, user_id: Optional[str], role: Optional[str]) -> bool:
        if not self.users and not self.roles:
            return True
        return (user_id is not None and user_id in self.users) or (role is not None and role in self.roles)


class SlackApprovalChannel(BaseModel):
    """A notification channel (3.3) of type slack with delivery "connection" (5.1 Slack app): interactive
    buttons and chat.update need the bot token, so incoming webhooks are refused for approvals."""
    model_config = ConfigDict(extra="forbid")
    channel: str = Field(min_length=1, max_length=64)


class EmailApprovalChannel(BaseModel):
    """An email notification channel (SMTP or a 5.1 Gmail / Outlook connection) + AgentOS user ids."""
    model_config = ConfigDict(extra="forbid")
    channel: str = Field(min_length=1, max_length=64)
    recipients: list[str] = Field(min_length=1, max_length=50)


class ApprovalSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str  # flow id
    approvers: ApproverRule = Field(default_factory=ApproverRule)
    expiry_minutes: int = Field(default=EXPIRY_DEFAULT_MIN, ge=EXPIRY_MIN_MIN, le=EXPIRY_MAX_MIN)
    slack: Optional[SlackApprovalChannel] = None
    email: Optional[EmailApprovalChannel] = None
    confidential_to_slack: bool = False
    confidential_to_email: bool = False
    updated_by: str = ""
    updated_ts: float = 0.0


class Claim(BaseModel):
    """First writer wins (insert_if_absent); id = "<run_id>:<node_id>:<version>"."""
    id: str
    run_id: str
    node_id: str
    version: int
    decision: bool
    user_id: Optional[str] = None
    username: str = ""
    channel: Literal["ui", "slack", "email"] = "ui"
    ts: float = 0.0


class ApprovalMessage(BaseModel):
    """Where an approval request was sent. id = opaque ``apr_...`` reference used in Slack buttons and links."""
    id: str
    flow_id: str
    run_id: str
    node_id: str
    version: int
    expires_ts: float
    created_ts: float
    lookalike: bool = False
    slack: Optional[dict] = None  # {"channel": name, "slack_channel_id", "ts", "connection_id"} after posting
    email: Optional[dict] = None  # {"channel": name, "recipients": [user ids], "sent": n}
    sent_to: list[str] = Field(default_factory=list)  # ["ui", "slack:#name", "email:2 users"] (display)
    decided: Optional[dict] = None  # {"by", "decision", "channel", "ts"}
    reminder: bool = False  # 5.2 D11: sent again by the approval_waiting alert


class IdentityLink(BaseModel):
    """id = "slack:<team_id>:<slack_user_id>"."""
    id: str
    provider: Literal["slack"] = "slack"
    team_id: str
    slack_user_id: str
    user_id: str
    linked_by: str
    method: Literal["oidc", "admin"]
    created_ts: float

    @field_validator("team_id", "slack_user_id")
    @classmethod
    def _slack_id(cls, v: str) -> str:
        if not SLACK_ID_RE.fullmatch(v or ""):
            raise ValueError("Slack ids look like T0123ABCD / U0123ABCD")
        return v


class ApprovalRef(BaseModel):
    """Email link reference: id = sha256(ref). The raw reference is never stored."""
    id: str
    message_id: str
    flow_id: str
    run_id: str
    node_id: str
    version: int
    expires_ts: float
    used: bool = False


class SlackConfig(BaseModel):
    """Admin config (id "slack"). Secrets are vault NAMES only: the signing secret verifies HTTP interactions, the
    app-level token opens Socket Mode. ``app_id`` = the 5.1 Slack provider app used for Sign in with Slack."""
    model_config = ConfigDict(extra="forbid")
    id: Literal["slack"] = "slack"
    app_id: Optional[str] = None
    signing_secret_ref: Optional[str] = None
    app_token_ref: Optional[str] = None
    socket_mode: bool = False
    allowed_team_ids: list[str] = Field(default_factory=list, max_length=20)  # empty = any linked workspace
    updated_by: str = ""
    updated_ts: float = 0.0


SIGNING_SECRET_NAME = "slack_approvals.signing_secret"
APP_TOKEN_NAME = "slack_approvals.app_token"


def link_id(team_id: str, slack_user_id: str) -> str:
    return f"slack:{team_id}:{slack_user_id}"


def claim_id(run_id: str, node_id: str, version: int) -> str:
    return f"{run_id}:{node_id}:{version}"
