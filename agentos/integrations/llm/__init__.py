"""
AgentOS LLM module initialization
"""

from agentos.integrations.llm.provider_registry import PROVIDER_REGISTRY, get_available_providers
from agentos.integrations.llm.router_factory import build_router, check_ollama_reachable
from agentos.integrations.llm.llm_client import LLMClient, AgentOSLLMError, AgentOSChatModel, AgentOSCrewAILLM

__all__ = [
    "PROVIDER_REGISTRY",
    "get_available_providers",
    "build_router",
    "check_ollama_reachable",
    "LLMClient",
    "AgentOSLLMError",
    "AgentOSChatModel",
    "AgentOSCrewAILLM",
]
