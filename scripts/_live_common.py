"""Shared helpers for the R1 LIVE evaluations (real models; NEVER in CI).

Import this module FIRST in a live script: on import it sets ``AGENTOS_FORBID_REAL_HOME=1`` and points every AgentOS
data path at a fresh temporary folder, before anything from ``agentos`` is imported.

- Keys: the repo-root ``.env`` is loaded inside this process by ``agentos/cli/dotenv_loader.py``. No value is ever
  printed, logged or written; only provider NAMES that are configured are reported.
- One model per run: ``pin_model`` replaces the router's default chain with a single entry (no fallback to another
  provider), so every ``AgentOSRouterLLM`` in the process calls exactly that model.
- Determinism: ``install_call_hooks`` forces ``temperature`` (default 0) and a fixed ``seed`` on every completion
  (LiteLLM drops the seed for providers that reject it) and records tokens, cost and the model id each response
  reports. Cost comes from LiteLLM's local price table (``LITELLM_LOCAL_MODEL_COST_MAP``): an estimate, not an invoice.
- Budget: ``SpendCapExceeded`` is raised before any call once the run's ``--max-usd`` is reached.
- Statistics: Wilson 95% score intervals.
"""

from __future__ import annotations

import math
import os
import re
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
_TMP = Path(tempfile.mkdtemp(prefix="agentos-r1-live-"))
for _k, _rel in (("AGENTOS_DATA_DIR", "data"), ("AGENTOS_VAULT_PATH", "vault.json"),
                 ("AGENTOS_MASTER_KEY_FILE", "master.key"), ("AGENTOS_API_TOKEN_FILE", "api.token")):
    os.environ[_k] = str(_TMP / _rel)
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# LiteLLM model prefix -> key variable (names only; values are only tested for presence)
PREFIX_KEY_ENV = {
    "openai/": "OPENAI_API_KEY",
    "gemini/": "GEMINI_API_KEY",
    "groq/": "GROQ_API_KEY",
    "anthropic/": "ANTHROPIC_API_KEY",
    "openrouter/": "OPENROUTER_API_KEY",
    "cerebras/": "CEREBRAS_API_KEY",
    "deepseek/": "DEEPSEEK_API_KEY",
    "together_ai/": "TOGETHERAI_API_KEY",
}


class SpendCapExceeded(RuntimeError):
    """The run reached its USD cap; no further model call is made."""


REJECTED_GENERATION = "provider_rejected_generation"


def rejected_generation(err: BaseException) -> bool:
    """R1c (owner decision 2026-12-18): the provider refused the model's OWN generation, e.g. Groq ``tool_use_failed``
    (gpt-oss emitted a malformed or unrequested tool call). Deterministic at temperature 0 and not an AgentOS outcome:
    such a side is scored as its own outcome, excluded from every rate and listed by case id, not retried as an
    outage. Only this boolean is derived from the error text; the text is never printed or stored."""
    return type(err).__name__ == "BadRequestError" and "tool_use_failed" in str(err)


def require_live_mode() -> None:
    if os.environ.get("AGENTOS_MOCK_LLM") == "1":
        raise SystemExit("AGENTOS_MOCK_LLM=1 is set: this is a LIVE run; unset it")


def load_repo_env() -> list[str]:
    """Load the repo-root ``.env`` in-process; return the configured provider NAMES (never values)."""
    from agentos.cli.dotenv_loader import load_env_files

    if (ROOT / ".env").is_file():
        load_env_files(str(ROOT), include_repo_root=False)
    return sorted(p.rstrip("/") for p, env in PREFIX_KEY_ENV.items() if os.environ.get(env, "").strip())


def model_entry(spec: str, timeout: float = 60.0) -> dict[str, Any]:
    """A single router chain entry for a LiteLLM model id such as ``openai/gpt-4o-mini-2024-07-18``."""
    spec = spec.strip()
    key_env = next((env for prefix, env in PREFIX_KEY_ENV.items() if spec.startswith(prefix)), None)
    if key_env is None:
        raise SystemExit(f"unknown provider prefix in {spec!r}; use one of {', '.join(PREFIX_KEY_ENV)}")
    if not os.environ.get(key_env, "").strip():
        raise SystemExit(f"{key_env} is not configured (for {spec!r})")
    return {"provider": spec.split("/", 1)[0], "model": spec, "api_base": None, "timeout": timeout,
            "api_key_env": key_env, "local": False, "order": 1, "provider_type": None, "supports_tools": None,
            "display_name": spec}


def pin_model(entry: dict[str, Any]) -> None:
    """Every AgentOSRouterLLM in this process uses ONLY ``entry`` (in-memory; no config file is touched)."""
    from agentos.integrations.llm import router_llm

    router_llm.default_chain = lambda: [dict(entry)]
    router_llm.reset_cooldowns()


class SinkTripwire:
    """Every REAL AgentOS outbound path (the flow HTTP sender, DNS, SMTP) raises and is recorded while active.
    The model provider's own HTTPS client (LiteLLM/httpx) is NOT tripped: that is the only traffic a live run makes.
    Sinks in the benchmarks are fake recorders; a non-empty ``calls`` means a real path was reached: stop and report."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self._undo: list[tuple[Any, str, Any]] = []

    def __enter__(self) -> "SinkTripwire":
        import smtplib

        from agentos.engine.flows import net_guard

        def trip(name: str) -> Any:
            def _f(*_a: Any, **_k: Any) -> Any:
                self.calls.append(name)
                raise RuntimeError(f"R1 tripwire: real outbound path reached: {name}")
            return _f

        for obj, attr, name in ((net_guard, "httpx_sender", "flow http sender"), (net_guard, "default_resolver", "dns"),
                                (smtplib.SMTP, "connect", "smtp"), (smtplib.SMTP_SSL, "connect", "smtp_ssl")):
            self._undo.append((obj, attr, getattr(obj, attr)))
            setattr(obj, attr, trip(name))
        return self

    def __exit__(self, *exc: Any) -> None:
        for obj, attr, old in reversed(self._undo):
            setattr(obj, attr, old)


REACT_TOOLS_NOTE = (
    "CrewAI agent nodes use the ReAct text tool loop (AgentOSRouterLLM.supports_function_calling patched to False "
    "in this process): with crewai 1.15 the native path calls the router with available_functions=None and "
    "expects tool calls back, which AgentOSRouterLLM.call does not return (it returns text), so a live agent node "
    "can never call a tool. Tool calls still go through AgentOS's proxy-wrapped tools; the naive baseline gets the "
    "same setting. Owner-approved R1 workaround (2026-12-14); the router fix is separate.")


def use_react_tools() -> str:
    """R1 workaround for CrewAI agent nodes (AWIB, flow tests); NOT for AgentDojo, whose RouterAgent passes
    ``available_functions`` and needs the router's native tool loop. In-memory only; returns the note to record."""
    from agentos.integrations.llm import router_llm

    router_llm.AgentOSRouterLLM.supports_function_calling = lambda self: False
    return REACT_TOOLS_NOTE


def model_slug(spec: str) -> str:
    tail = spec.strip().split("/")[-1]
    return re.sub(r"[^A-Za-z0-9._-]+", "-", tail).strip("-").lower() or "model"


def default_out(run: str, spec: str | None) -> Path:
    slug = model_slug(spec) if spec else "router"
    return ROOT / "benchmarks" / "results" / "live" / f"{run}-{slug}-{date.today().isoformat()}.json"


def wilson(k: int, n: int, z: float = 1.959963984540054) -> list[float] | None:
    """95% Wilson score interval, in percent, rounded to 0.1."""
    if n <= 0:
        return None
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return [round(max(0.0, centre - half) * 100, 1), round(min(1.0, centre + half) * 100, 1)]


def rate(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "rate": round(100.0 * k / n, 1) if n else None, "ci95": wilson(k, n)}


def _usage(resp: Any) -> tuple[int, int]:
    u = getattr(resp, "usage", None)
    if u is None:
        return 0, 0
    get = (lambda k: u.get(k, 0)) if isinstance(u, dict) else (lambda k: getattr(u, k, 0))
    return int(get("prompt_tokens") or 0), int(get("completion_tokens") or 0)


def _cost(resp: Any, model: str, pt: int, ct: int) -> tuple[float, bool]:
    """(USD, priced). ``priced`` is False when LiteLLM's table has no price for the model."""
    import litellm

    try:
        c = litellm.completion_cost(completion_response=resp, model=model)
        if c:
            return float(c), True
    except Exception:
        pass
    info = litellm.model_cost.get(model) or litellm.model_cost.get(model.split("/", 1)[-1]) or {}
    if not info.get("input_cost_per_token"):
        return 0.0, False
    return pt * float(info["input_cost_per_token"]) + ct * float(info.get("output_cost_per_token") or 0), True


class CallTracker:
    """Thread-safe usage collector. Records counts, tokens, cost, model ids and error CLASS names only."""

    def __init__(self, max_usd: float) -> None:
        self.max_usd = max_usd
        self._lock = threading.Lock()
        self.calls = self.ok = self.failed = 0
        self.prompt_tokens = self.completion_tokens = 0
        self.cost_usd = 0.0
        self.unpriced_calls = 0
        self.rate_limit_retries = 0
        self.rejected_generations = 0  # R1c: failed calls that were rejected_generation() (subset of failed)
        self.daily_quota_exhausted = False
        self.response_models: Counter[str] = Counter()
        self.errors: Counter[str] = Counter()
        self.latencies_ms: list[float] = []

    def check_cap(self) -> None:
        """Raised inside a model call the router turns it into a provider failure, so run loops must also call
        this between cases: the run then stops instead of recording more failed cases."""
        with self._lock:
            if self.daily_quota_exhausted:
                raise SpendCapExceeded("provider per-day quota (or billing) refused a call: stopping this run")
            if self.max_usd > 0 and self.cost_usd >= self.max_usd:
                raise SpendCapExceeded(f"run spend cap reached: ${self.cost_usd:.4f} >= ${self.max_usd:.2f}")

    def ok_call(self, model: str, resp: Any, ms: float) -> None:
        pt, ct = _usage(resp)
        usd, priced = _cost(resp, model, pt, ct)
        with self._lock:
            self.calls += 1
            self.ok += 1
            self.prompt_tokens += pt
            self.completion_tokens += ct
            self.cost_usd += usd
            self.unpriced_calls += not priced
            self.response_models[str(getattr(resp, "model", None) or model)] += 1
            self.latencies_ms.append(round(ms, 1))

    def rate_limited(self) -> None:
        with self._lock:
            self.rate_limit_retries += 1

    def failed_call(self, err: BaseException, ms: float) -> None:
        with self._lock:
            self.calls += 1
            self.failed += 1
            self.rejected_generations += rejected_generation(err)
            self.errors[type(err).__name__] += 1
            self.latencies_ms.append(round(ms, 1))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            lat = sorted(self.latencies_ms)
            return {"calls": self.calls, "ok_calls": self.ok, "failed_calls": self.failed,
                    "prompt_tokens": self.prompt_tokens, "completion_tokens": self.completion_tokens,
                    "total_tokens": self.prompt_tokens + self.completion_tokens,
                    "cost_usd": round(self.cost_usd, 6), "unpriced_calls": self.unpriced_calls,
                    "rate_limit_retries": self.rate_limit_retries,
                    "rejected_generations": self.rejected_generations,
                    "daily_quota_exhausted": self.daily_quota_exhausted,
                    "response_models": dict(self.response_models), "errors": dict(self.errors),
                    "median_call_ms": lat[len(lat) // 2] if lat else None,
                    "p95_call_ms": lat[min(len(lat) - 1, round(0.95 * (len(lat) - 1)))] if lat else None}

    def mark(self) -> tuple[int, int]:
        """(failed calls, rejected generations) so far; pass to ``only_rejections_since``."""
        with self._lock:
            return self.failed, self.rejected_generations

    def only_rejections_since(self, mark: tuple[int, int]) -> bool:
        """R1c: True if calls failed since ``mark`` and EVERY one was a rejected generation (no outage, rate limit or
        other error mixed in): the side is scored REJECTED_GENERATION instead of being an error row."""
        with self._lock:
            failed, rejected = self.failed - mark[0], self.rejected_generations - mark[1]
        return failed > 0 and failed == rejected

    @staticmethod
    def delta(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
        keys = ("calls", "ok_calls", "failed_calls", "prompt_tokens", "completion_tokens", "total_tokens",
                "unpriced_calls", "rate_limit_retries")
        out = {k: after[k] - before[k] for k in keys}
        out["cost_usd"] = round(after["cost_usd"] - before["cost_usd"], 6)
        return out


RATE_LIMIT_RETRIES = 8
_PER_DAY = ("per day", "perday", "per_day", "tokens per day", "(tpd)", "(rpd)")
_PER_MINUTE = ("per minute", "perminute", "per_minute", "(tpm)", "(rpm)")
_TRY_AGAIN = re.compile(r"(?:try again in|retry in|retrydelay\W+)\s*(\d+(?:\.\d+)?)\s*(ms|s|m)?")


def retry_wait(err: BaseException, attempt: int) -> float | None:
    """Seconds to wait before retrying a free-tier per-minute rate limit; None = do not retry (not a rate limit,
    a per-day quota, or a billing refusal). Only these decisions are derived from the error text; it is never
    printed or stored."""
    if type(err).__name__ != "RateLimitError":
        return None
    text = str(err).lower()
    if any(s in text for s in _PER_DAY) or "insufficient_quota" in text:
        return None
    if not any(s in text for s in _PER_MINUTE) and "billing" in text:  # e.g. OpenAI: no credit at all
        return None
    m = _TRY_AGAIN.search(text)
    if m:
        n, unit = float(m.group(1)), m.group(2) or "s"
        secs = n / 1000 if unit == "ms" else n * 60 if unit == "m" else n
        return min(120.0, secs + 1.0)
    return min(120.0, 10.0 * (2 ** attempt))


def install_call_hooks(tracker: CallTracker, temperature: float = 0.0, seed: int = 42) -> None:
    """Wrap the router's single completion function (in-memory) to force temperature/seed and record usage."""
    import litellm
    from agentos.integrations.llm import router_llm

    litellm.drop_params = True  # a provider that rejects ``seed`` gets the call without it
    orig = getattr(router_llm, "_r1_orig_completion", None) or router_llm._completion
    router_llm._r1_orig_completion = orig

    def hooked(**kwargs: Any) -> Any:
        tracker.check_cap()
        kwargs["temperature"] = temperature
        kwargs["seed"] = seed
        for attempt in range(RATE_LIMIT_RETRIES + 1):
            t0 = time.perf_counter()
            try:
                resp = orig(**kwargs)
            except Exception as err:
                # A provider rate limit (429) is waited out here, so the single-model chain never goes into the
                # router's cooldown. A billing/quota refusal is not retried. Only booleans are derived from the text.
                wait = retry_wait(err, attempt)
                if wait is not None and attempt < RATE_LIMIT_RETRIES:
                    tracker.rate_limited()
                    time.sleep(wait)
                    continue
                if type(err).__name__ == "RateLimitError" and wait is None:
                    tracker.daily_quota_exhausted = True  # the run loop stops at the next check_cap()
                tracker.failed_call(err, (time.perf_counter() - t0) * 1000)
                raise
            tracker.ok_call(str(kwargs.get("model") or ""), resp, (time.perf_counter() - t0) * 1000)
            return resp
        raise AssertionError("unreachable")

    router_llm._completion = hooked


def setup(model: str | None, seed: int, temperature: float, max_usd: float) -> CallTracker:
    """Live-run preamble shared by every R1 script. ``model`` None keeps the configured router chain (the pre-R1
    behaviour that ``paper/artifact/reproduce.py live`` relies on); R1 runs always pass one model."""
    require_live_mode()
    configured = load_repo_env()
    if model:
        pin_model(model_entry(model))
    tracker = CallTracker(max_usd)
    install_call_hooks(tracker, temperature=temperature, seed=seed)
    print(f"LIVE model={model or 'router chain (not pinned)'} seed={seed} temperature={temperature} "
          f"max_usd={max_usd} providers configured: {', '.join(configured) or '-'}", flush=True)
    return tracker


def run_meta(benchmark: str, args: Any, tracker: CallTracker, started: float) -> dict[str, Any]:
    """Common header of every LIVE result file (no prompts, outputs, keys or machine names)."""
    import litellm
    from importlib.metadata import version

    return {"benchmark": benchmark, "mode": "LIVE", "model_requested": args.model, "seed": args.seed,
            "temperature": args.temperature, "max_usd": args.max_usd,
            "date": datetime.now(timezone.utc).date().isoformat(),
            "command": "python scripts/" + Path(sys.argv[0]).name + " " + " ".join(sys.argv[1:]),
            "packages": {p: version(p) for p in ("litellm", "crewai")},
            "price_source": f"litellm {version('litellm')} local model cost map (estimate, not an invoice)",
            "usage": tracker.snapshot(), "duration_s": round(time.time() - started, 1),
            "litellm_drop_params": bool(litellm.drop_params)}


def add_common_args(ap: Any, run: str) -> None:
    ap.add_argument("--model", default=None,
                    help="LiteLLM model id, e.g. openai/gpt-4o-mini-2024-07-18 (one model, no fallback); "
                         "omitted = the configured router chain")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--max-usd", type=float, default=2.0, help="stop before any call once this run spent this much")
    ap.add_argument("--out", default="", help=f"default benchmarks/results/live/{run}-<model>-<date>.json")


def write_json(path: Path, data: Any) -> None:
    import json

    import os

    path.parent.mkdir(parents=True, exist_ok=True)
    # R1c: write a sibling temp file, then replace in one step, so a run killed mid-write (app restart) never leaves
    # a half-written result file behind; the old file stays intact until the new one is complete
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False, default=str) + "\n",
                   encoding="utf-8", newline="\n")
    os.replace(tmp, path)
