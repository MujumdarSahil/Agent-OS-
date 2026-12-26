"""Deprecated: ``agentos.core`` moved in 2.0-R (docs/evidence/2.0-R.md).

Its modules now live in ``agentos.legacy`` (Agent, Squad, Planner, ...), ``agentos.governance``
(GovernanceEngine), ``agentos.storage``, ``agentos.security`` and ``agentos.cli``. ``agentos.core.<module>``
imports keep working through ``agentos._compat``; this package keeps its old re-exports. Removed no earlier
than 2.1.
"""

import warnings

warnings.warn(
    "agentos.core is deprecated since 2.0-R; import from agentos.legacy, agentos.governance, "
    "agentos.storage, agentos.security or agentos.cli instead.",
    DeprecationWarning,
    stacklevel=2,
)

from agentos.legacy.agent import Agent, AgentStatus, AgentIdentity, ResourceQuota
from agentos.legacy.squad import Squad, SquadRole, Mission
from agentos.governance.governance_engine import (
    GovernanceEngine,
    Policy,
    PolicyType,
    PolicyDecision,
)
from agentos.legacy.security_agents import SecurityAgent, ScriptAuthorAgent

__all__ = [
    "Agent",
    "AgentStatus",
    "AgentIdentity",
    "ResourceQuota",
    "Squad",
    "SquadRole",
    "Mission",
    "GovernanceEngine",
    "Policy",
    "PolicyType",
    "PolicyDecision",
    "SecurityAgent",
    "ScriptAuthorAgent",
]
