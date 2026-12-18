"""
AgentOS - A production-grade multi-agent framework
"""

# 2.0-R: old (pre-restructure) import paths resolve to their new modules; must run before any other import.
from agentos import _compat as _compat_aliases

_compat_aliases.install()

from agentos.__version__ import __version__
from agentos.exceptions import (
    AgentOSError,
    AgentOSLLMError,
    AgentOSRegistryError,
    AgentOSGovernanceError,
    AgentOSPackagingError,
)

from agentos.legacy.agent import Agent
from agentos.legacy.squad import Squad
from agentos.governance.governance_engine import GovernanceEngine, PolicyDecision
from agentos.legacy.router import TaskRouter
from agentos.legacy.planner import Planner, TaskGraph
from agentos.legacy.umb_adapter import UMBAdapter, MemoryEntry
from agentos.legacy.base import (
    BaseAgent,
    BaseTool,
    BaseMemory,
    BaseMCPPlugin,
    AgentRegistry,
    ToolRegistry,
)

# Cybersecurity extension (optional imports)
try:
    from agentos.legacy.cybersecurity_agents import (
        TriageAgent,
        InvestigatorAgent,
        SandboxAnalystAgent,
        ComplianceAgent,
        ResponderAgent,
        ThreatHuntingAgent,
        ReviewerAgent,
    )
    from agentos.legacy.mcp_connectors.security_mcp import (
        AlertIngestMCP,
        LogAnalysisMCP,
        ThreatIntelMCP,
        SandboxMCP,
        PasswordAuditMCP,
        ResponseActionMCP,
        ModelHubMCP,
    )
    CYBERSECURITY_AVAILABLE = True
except ImportError:
    CYBERSECURITY_AVAILABLE = False

__all__ = [
    "__version__",
    "AgentOSError",
    "AgentOSLLMError",
    "AgentOSRegistryError",
    "AgentOSGovernanceError",
    "AgentOSPackagingError",
    "Agent",
    "Squad",
    "GovernanceEngine",
    "PolicyDecision",
    "TaskRouter",
    "Planner",
    "TaskGraph",
    "UMBAdapter",
    "MemoryEntry",
    "BaseAgent",
    "BaseTool",
    "BaseMemory",
    "BaseMCPPlugin",
    "AgentRegistry",
    "ToolRegistry",
    "CYBERSECURITY_AVAILABLE",
]

# Add cybersecurity exports if available
if CYBERSECURITY_AVAILABLE:
    __all__.extend([
        "TriageAgent",
        "InvestigatorAgent",
        "SandboxAnalystAgent",
        "ComplianceAgent",
        "ResponderAgent",
        "ThreatHuntingAgent",
        "ReviewerAgent",
        "AlertIngestMCP",
        "LogAnalysisMCP",
        "ThreatIntelMCP",
        "SandboxMCP",
        "PasswordAuditMCP",
        "ResponseActionMCP",
        "ModelHubMCP",
    ])

