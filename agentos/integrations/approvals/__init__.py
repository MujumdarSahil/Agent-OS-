"""5.2 remote approvals (Slack + email): domain models, stores, Slack signature check and message rendering.

No FastAPI / Mongo imports here (ports and adapters). The ONE decide path lives in
``agentos_server/approvals/decide.py``; nothing in this package decides an approval. Design: docs/evidence/5.2.md.
"""

from agentos.integrations.approvals.models import (
    ApprovalMessage,
    ApprovalRef,
    ApprovalSettings,
    ApproverRule,
    Claim,
    EmailApprovalChannel,
    IdentityLink,
    SlackApprovalChannel,
)
from agentos.integrations.approvals.store import ApprovalStore, approval_store_for

__all__ = [
    "ApprovalMessage", "ApprovalRef", "ApprovalSettings", "ApprovalStore", "ApproverRule", "Claim",
    "EmailApprovalChannel", "IdentityLink", "SlackApprovalChannel", "approval_store_for",
]
