"""What this deployment actually is, for display to every signed-in user.

No secrets and no network calls: provider objects are only constructed, which also applies the LOCAL-mode host
check. Describing the provider in use (not just the configured model name) keeps the report honest when, for
example, a deterministic test provider is active.
"""
import os
from urllib.parse import urlparse

from ..config import DeploymentMode, Settings, WorkspaceType
from ..embeddings import get_embedding_provider
from ..llm import get_llm_provider


def _describe(factory, settings: Settings, configured_provider: str) -> dict:
    try:
        provider = factory(settings)
        return {"provider": getattr(provider, "name", configured_provider), "model": getattr(provider, "model", None)}
    except Exception as exc:  # a refused endpoint or unknown provider is itself the answer
        return {"provider": configured_provider, "model": None, "error": str(exc)}


def describe_deployment(settings: Settings, embedding_factory=get_embedding_provider, llm_factory=get_llm_provider) -> dict:
    embedding = _describe(embedding_factory, settings, settings.embedding_provider)
    llm = _describe(llm_factory, settings, settings.llm_provider)
    uses_ollama = "ollama" in (embedding["provider"], llm["provider"])
    return {
        "mode": settings.mode.value,
        "workspace_type": settings.effective_workspace_type.value,
        "desktop_company_setup_available": (
            settings.mode == DeploymentMode.LOCAL
            and settings.effective_workspace_type == WorkspaceType.PERSONAL
            and bool(os.environ.get("CYBERSHADOW_DESKTOP_WORKSPACE_FILE"))
            and bool(os.environ.get("CYBERSHADOW_DESKTOP_STARTUP_TOKEN"))
        ),
        "local_enforced": settings.mode == DeploymentMode.LOCAL,  # in LOCAL mode the providers refuse any model host that is not allow-listed
        "external_ai_enabled": settings.cloud_ai_enabled,
        "web_access_enabled": settings.effective_workspace_type == WorkspaceType.COMPANY and settings.agent_tools_enabled and settings.web_tool_enabled,
        "embedding": embedding,
        "llm": llm,
        "model_endpoint_host": (urlparse(settings.ollama_url).hostname or "") if uses_ollama else None,
    }
