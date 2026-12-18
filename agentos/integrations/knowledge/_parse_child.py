"""Isolated child process entry point for knowledge-base document parsing (5.5 Part 0).

Launched via ``python -I <_parse_child.py>`` with a minimal environment (no AGENTOS_* vars,
no secrets, no network). Loads ``parsers.py`` directly via importlib so ``agentos/__init__.py``
(and heavy dependencies like crewai/litellm) are never imported.

Protocol:
  stdin  -> one JSON object: {"filename": str, "data_b64": str, "timeout_s": float, "memory_bytes": int | None}
  stdout -> one JSON line:   {"ok": true, "type": ..., "pages": ..., "page_count": ..., "hidden": ..., "exfil": ...}
                             or {"ok": false, "error_type": "ParseTimeout" | "ParseError" | ..., "error": str}
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any


def _load_parsers() -> Any:
    parsers_path = Path(__file__).with_name("parsers.py")
    spec = importlib.util.spec_from_file_location("agentos_kb_parsers", str(parsers_path))
    if spec is None or spec.loader is None:  # pragma: no cover
        raise RuntimeError("Could not load knowledge parsers module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _apply_posix_memory_limit(memory_bytes: int | None) -> None:
    if not memory_bytes or memory_bytes <= 0:
        return
    try:
        import resource
    except ImportError:
        return
    limit = int(memory_bytes)
    for rlimit_name in ("RLIMIT_AS", "RLIMIT_DATA"):
        rlimit = getattr(resource, rlimit_name, None)
        if rlimit is None:
            continue
        try:
            _soft, hard = resource.getrlimit(rlimit)
            target = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
            resource.setrlimit(rlimit, (target, hard))
            return
        except (OSError, ValueError):
            continue


def _emit(payload: dict[str, Any]) -> None:
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()


def main() -> int:
    parsers = _load_parsers()
    try:
        req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        filename = str(req["filename"])
        data = base64.b64decode(req["data_b64"])
        timeout_s = float(req.get("timeout_s", parsers.DEFAULT_TIMEOUT_S))
        memory_bytes = req.get("memory_bytes")
        _apply_posix_memory_limit(int(memory_bytes) if memory_bytes else None)

        doc = parsers.parse(filename, data, timeout_s)
        _emit({
            "ok": True,
            "type": doc.type,
            "pages": [[p, t] for p, t in doc.pages],
            "page_count": doc.page_count,
            "hidden": doc.hidden,
            "exfil": doc.exfil,
        })
        return 0
    except parsers.ParseTimeout as e:
        _emit({"ok": False, "error_type": "ParseTimeout", "error": str(e)})
        return 0
    except parsers.ParseError as e:
        _emit({"ok": False, "error_type": "ParseError", "error": str(e)})
        return 0
    except MemoryError:
        _emit({"ok": False, "error_type": "ParseError", "error": "parsing exceeded the memory limit"})
        return 0
    except Exception as e:
        _emit({"ok": False, "error_type": type(e).__name__, "error": f"the document could not be parsed ({type(e).__name__})"})
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
