"""Early bootstrap for true offline mode (4.4 review).

Runs at process startup BEFORE any third-party libraries (LiteLLM, CrewAI, tiktoken, etc.)
are imported. Reads AGENTOS_OFFLINE and checks persisted system settings file directly
(zero external imports). If offline mode is enabled:
- Sets LITELLM_LOCAL_MODEL_COST_MAP=True
- Sets CREWAI_DISABLE_TELEMETRY=true, CREWAI_TELEMETRY_OPT_OUT=1 and CREWAI_TRACING_ENABLED=false
- Sets OTEL_SDK_DISABLED=true
- Protects tiktoken against remote downloads
- Provides character-count token estimation fallback for litellm
"""

from __future__ import annotations

import json
import os
from pathlib import Path


def is_offline_mode_early() -> bool:
    env_val = os.environ.get("AGENTOS_OFFLINE", "").strip().lower()
    if env_val in ("1", "true", "yes", "on"):
        return True

    # Check candidate persisted system_settings locations
    candidates: list[Path] = []
    if "AGENTOS_PROJECT" in os.environ and os.environ["AGENTOS_PROJECT"]:
        candidates.append(Path(os.environ["AGENTOS_PROJECT"]) / ".agentos" / "state" / "system_settings.json")
    candidates.append(Path.cwd() / ".agentos" / "state" / "system_settings.json")
    if "AGENTOS_DATA_DIR" in os.environ and os.environ["AGENTOS_DATA_DIR"]:
        candidates.append(Path(os.environ["AGENTOS_DATA_DIR"]).parent / "state" / "system_settings.json")

    for path in candidates:
        try:
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("offline_mode") is True:
                    return True
        except Exception:
            continue
    return False


def bootstrap_offline_mode() -> bool:
    """Check offline mode and configure process environment and offline fallbacks before any model imports."""
    if not is_offline_mode_early():
        return False

    os.environ["AGENTOS_OFFLINE"] = "1"
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
    os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"
    os.environ["CREWAI_TELEMETRY_OPT_OUT"] = "1"
    os.environ["CREWAI_TRACING_ENABLED"] = "false"
    os.environ["OTEL_SDK_DISABLED"] = "true"

    # Protect tiktoken from downloading remote files
    try:
        import tiktoken.load
        orig_read = getattr(tiktoken.load, "read_file", None)
        if orig_read is not None and not getattr(orig_read, "_is_offline_guarded", False):
            def _offline_read_file(blobpath: str) -> bytes:
                if str(blobpath).startswith(("http://", "https://")):
                    raise RuntimeError(f"offline mode: downloading tiktoken encodings from {blobpath} is refused")
                return orig_read(blobpath)
            _offline_read_file._is_offline_guarded = True
            tiktoken.load.read_file = _offline_read_file
    except Exception:
        pass

    # Provide offline fallback for litellm token_counter if tiktoken download is refused or uncached
    try:
        import litellm
        setattr(litellm, "local_model_cost_map", True)
        orig_tc = getattr(litellm, "token_counter", None)
        if orig_tc is not None and not getattr(orig_tc, "_is_offline_wrapped", False):
            def _offline_token_counter(*args, **kwargs):
                try:
                    return orig_tc(*args, **kwargs)
                except Exception:
                    # Offline fallback: character-count estimate (~4 characters per token)
                    text = kwargs.get("text") or (args[1] if len(args) > 1 else "")
                    if not text and "messages" in kwargs and isinstance(kwargs["messages"], list):
                        parts = []
                        for m in kwargs["messages"]:
                            if isinstance(m, dict):
                                parts.append(str(m.get("content", "")))
                        text = " ".join(parts)
                    if isinstance(text, str) and text:
                        return max(1, len(text) // 4)
                    return 1
            _offline_token_counter._is_offline_wrapped = True
            litellm.token_counter = _offline_token_counter
    except Exception:
        pass

    return True


# Run automatically on module load
bootstrap_offline_mode()
