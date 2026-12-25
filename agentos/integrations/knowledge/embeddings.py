"""4.5 embeddings through the AgentOS provider registry (design: docs/evidence/4.5.md D5).

The SAME rules as chat models (4.4), checked at CALL time on every embedding call:
- SECRET data: only a provider that passes ``verify_local_endpoint`` (loopback, or an admin-trusted private host);
- CONFIDENTIAL data: the same when the data-residency option is on;
- offline mode: local providers only, for every level;
- a cloud provider is never "local", whatever it is called.
For http the verified IP replaces the host name (DNS TOCTOU, as in 4.4).

Local providers (Ollama ``/api/embed``, OpenAI-compatible ``/embeddings``) are called with a direct HTTP request (no
proxy from the environment); cloud providers through ``litellm.embedding``. ``mock`` exists only in MOCK mode
(deterministic, in process, no network). Every call produces a usage record (``kind: "embedding"``) passed to
``on_record``; ``before_attempt`` (the run guard / budgets) runs before each request.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

from agentos.storage.system_settings import get_trusted_private_hosts, is_confidential_local_only, is_offline_mode
from agentos.integrations.llm.provider_registry import EMBEDDING_REGISTRY
from agentos.integrations.llm.local_verification import rewrite_local_http_url, verify_local_endpoint

BATCH = 32
TIMEOUT_S = 30.0
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MOCK_DIM = 64
LOCAL_TYPES = ("ollama", "local_openai", "mock")


class EmbeddingRefused(RuntimeError):
    """Refused before any data left the process (local check, offline mode, unknown provider)."""


class EmbeddingFailed(RuntimeError):
    """The provider was called and failed (message is AgentOS-written or scrubbed)."""


def mock_mode() -> bool:
    return os.environ.get("AGENTOS_MOCK_LLM") == "1"


def provider(name: Optional[str]) -> Optional[dict[str, Any]]:
    for p in EMBEDDING_REGISTRY:
        if p["name"] == name:
            if p["type"] == "mock" and not mock_mode():
                return None
            return dict(p)
    return None


def base_url(p: dict[str, Any]) -> Optional[str]:
    if p["type"] == "mock":
        return None
    env = p.get("base_url_env")
    url = (os.environ.get(env) if env else None) or p.get("default_base_url")
    return url.rstrip("/") if url else None


def needs_local(level: str) -> bool:
    return (level == "secret" or (level == "confidential" and is_confidential_local_only()) or is_offline_mode())


def local_rule_reason(level: str) -> str:
    if is_offline_mode():
        return "offline mode: only local embedding providers may be used"
    if level == "secret":
        return "secret data may only go to a verified local embedding provider"
    return "data residency is on: confidential data may only go to a verified local embedding provider"


def settings_check(name: Optional[str], level: str) -> Optional[str]:
    """Settings-time refusal reason (None = acceptable): unknown provider, or a cloud provider where the level needs a
    local one. The call-time check still runs on every call."""
    p = provider(name)
    if p is None:
        return f"unknown embedding provider {name!r}"
    if p["type"] not in LOCAL_TYPES and needs_local(level):
        return local_rule_reason(level) + f" ({name} is a cloud provider)"
    return None


def call_time_check(p: dict[str, Any], level: str, resolver: Any = None) -> Optional[str]:
    """None if the call may go ahead; else the refusal reason. Returns the URL to use through ``p['_url']``."""
    url = base_url(p)
    p["_url"] = url
    if p["type"] == "mock":
        return None if mock_mode() else "the mock embedding provider exists only in MOCK mode"
    if not needs_local(level):
        return None
    if p["type"] not in LOCAL_TYPES:
        return local_rule_reason(level) + f" ({p['name']} is a cloud provider)"
    res = verify_local_endpoint(url, trusted_private_hosts=get_trusted_private_hosts(), resolver=resolver)
    if not res.ok:
        return local_rule_reason(level) + f" ({p['name']}: {res.reason})"
    if res.verified_ip and url and url.startswith("http://"):
        p["_url"] = rewrite_local_http_url(url, res.verified_ip)
    return None


def mock_vector(text: str, dim: int = MOCK_DIM) -> list[float]:
    from agentos.integrations.knowledge.search import tokenize

    v = [0.0] * dim
    for tok in tokenize(text):
        h = hashlib.sha256(tok.encode("utf-8")).digest()
        v[h[0] % dim] += 1.0 if h[1] % 2 == 0 else -1.0
    n = math.sqrt(sum(x * x for x in v))
    return [x / n for x in v] if n else v


def _post_json(url: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never an environment proxy
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise EmbeddingFailed(f"embedding server answered HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        raise EmbeddingFailed(f"embedding server not reachable ({type(e).__name__})") from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise EmbeddingFailed("embedding response too large")
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError:
        raise EmbeddingFailed("embedding server returned invalid JSON") from None


def _vectors_ok(vecs: Any, n: int) -> list[list[float]]:
    if not isinstance(vecs, list) or len(vecs) != n:
        raise EmbeddingFailed("embedding server returned the wrong number of vectors")
    out = []
    for v in vecs:
        if not isinstance(v, list) or not v or not all(isinstance(x, (int, float)) for x in v):
            raise EmbeddingFailed("embedding server returned a malformed vector")
        out.append([float(x) for x in v])
    return out


def _call(p: dict[str, Any], texts: list[str], key_lookup: Any) -> tuple[list[list[float]], int]:
    if p["type"] == "mock":
        return [mock_vector(t) for t in texts], sum(max(1, len(t) // 4) for t in texts)
    if p["type"] == "ollama":
        data = _post_json(f"{p['_url']}/api/embed", {"model": p["model"], "input": texts}, TIMEOUT_S)
        vecs = _vectors_ok(data.get("embeddings"), len(texts))
        return vecs, int(data.get("prompt_eval_count") or sum(max(1, len(t) // 4) for t in texts))
    if p["type"] == "local_openai":
        data = _post_json(f"{p['_url']}/embeddings", {"model": p["model"], "input": texts}, TIMEOUT_S)
        items = sorted(data.get("data") or [], key=lambda d: d.get("index", 0)) if isinstance(data, dict) else []
        vecs = _vectors_ok([d.get("embedding") for d in items], len(texts))
        return vecs, int(((data.get("usage") or {}).get("prompt_tokens")) or sum(max(1, len(t) // 4) for t in texts))
    # cloud: litellm
    import litellm

    key = None
    if key_lookup is not None and p.get("api_key_env"):
        try:
            key = key_lookup(p["name"], p["api_key_env"])
        except Exception:
            key = None
    from agentos.integrations.llm.provider_keys import NO_KEY_MESSAGE, provider_key

    key = key or provider_key(p.get("api_key_env"))
    if not key:  # F2: never call without a key, LiteLLM would use the instance's environment key
        raise EmbeddingFailed(NO_KEY_MESSAGE)
    try:
        resp = litellm.embedding(model=p["litellm_model"], input=texts, api_key=key, timeout=TIMEOUT_S)
    except Exception as e:
        from agentos.integrations.llm.router_llm import scrub_error_message

        raise EmbeddingFailed(f"{type(e).__name__}: {scrub_error_message(e, (key or '',))}") from None
    rows = resp.data if hasattr(resp, "data") else resp["data"]
    vecs = _vectors_ok([r["embedding"] if isinstance(r, dict) else r.embedding for r in rows], len(texts))
    usage = getattr(resp, "usage", None)
    tokens = int(getattr(usage, "prompt_tokens", 0) or 0) if usage is not None else 0
    return vecs, tokens


def embed(name: Optional[str], texts: list[str], level: str, *, resolver: Any = None,
          before_attempt: Optional[Callable[[dict[str, Any]], None]] = None,
          on_record: Optional[Callable[[dict[str, Any]], None]] = None,
          key_lookup: Any = None) -> list[list[float]]:
    """Vectors for ``texts`` (same order) from provider ``name`` for data of confidentiality ``level``.

    Raises EmbeddingRefused before anything leaves the process, EmbeddingFailed when the provider failed. Synchronous
    (call it in a worker thread from async code)."""
    p = provider(name)
    if p is None:
        raise EmbeddingRefused(f"unknown embedding provider {name!r}")
    entry = {"provider": p["name"], "model": p.get("litellm_model") or p.get("model"),
             "local": p["type"] in LOCAL_TYPES}
    out: list[list[float]] = []
    for i in range(0, len(texts), BATCH):
        batch = texts[i:i + BATCH]
        reason = call_time_check(p, level, resolver)  # every request: settings and DNS can change
        if reason:
            if on_record:
                on_record({**entry, "kind": "embedding", "status": "refused", "reason": reason, "attempts": [],
                           "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "latency_ms": 0,
                           "mock": p["type"] == "mock"})
            raise EmbeddingRefused(reason)
        if before_attempt is not None:
            before_attempt(entry)
        started = time.perf_counter()
        try:
            vecs, tokens = _call(p, batch, key_lookup)
        except EmbeddingFailed as e:
            if on_record:
                on_record({**entry, "kind": "embedding", "status": "failed", "attempts": [
                    {"provider": entry["provider"], "model": entry["model"], "error_class": "EmbeddingFailed",
                     "error_message": str(e)[:200]}], "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
                    "latency_ms": round((time.perf_counter() - started) * 1000, 1), "mock": p["type"] == "mock"})
            raise
        if on_record:
            on_record({**entry, "kind": "embedding", "status": "ok", "attempts": [], "prompt_tokens": tokens,
                       "completion_tokens": 0, "total_tokens": tokens,
                       "latency_ms": round((time.perf_counter() - started) * 1000, 1), "mock": p["type"] == "mock"})
        out.extend(vecs)
    return out


def providers_view(level: Optional[str] = None) -> list[dict[str, Any]]:
    """For the settings UI: every provider with its type and whether it is a local-type provider (no secrets)."""
    out = []
    for p in EMBEDDING_REGISTRY:
        if p["type"] == "mock" and not mock_mode():
            continue
        out.append({"name": p["name"], "display_name": p.get("display_name", p["name"]), "type": p["type"],
                    "model": p.get("litellm_model") or p.get("model"), "local_type": p["type"] in LOCAL_TYPES,
                    "base_url": base_url(p) if p["type"] in ("ollama", "local_openai") else None,
                    "allowed_for_level": (settings_check(p["name"], level) is None) if level else None})
    return out
