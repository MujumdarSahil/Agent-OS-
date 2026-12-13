"""Killable child-process runner for knowledge-base document parsing (5.5 Part 0).

Runs ``_parse_child.py`` via ``python -I`` with:
- a minimal environment (no AGENTOS_* vars, no provider keys, no PATH/HOME);
- process-tree termination via ``agentos.integrations.mcp.launcher`` (process group on POSIX,
  Windows Job Object on Windows) so timeouts never leave orphan threads or child trees;
- OS-enforced memory cap (POSIX ``resource`` limits; Windows Job Object memory limit);
- bounded concurrency via a loop-keyed ``asyncio.Semaphore`` (default 2);
- capped JSON stdout response (16 MB).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
import weakref
from pathlib import Path
from typing import Any, Optional

import anyio

from agentos.integrations.knowledge import parsers
from agentos.integrations.mcp.launcher import _record_pgid, kill_process_tree

DEFAULT_MAX_CONCURRENT_PARSES = 2
DEFAULT_MEMORY_LIMIT_MB = 512
MAX_STDOUT_BYTES = 16 * 1024 * 1024  # 16 MB JSON cap (MAX_TEXT_CHARS is 5M chars)

_CHILD_SCRIPT = Path(__file__).with_name("_parse_child.py")
_SEMAPHORES: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, tuple[int, asyncio.Semaphore]]" = (
    weakref.WeakKeyDictionary()
)


def max_concurrent_parses() -> int:
    try:
        val = int(os.environ.get("AGENTOS_KB_PARSE_CONCURRENCY") or DEFAULT_MAX_CONCURRENT_PARSES)
        return max(1, val)
    except ValueError:
        return DEFAULT_MAX_CONCURRENT_PARSES


def parse_memory_limit_bytes() -> int:
    try:
        mb = int(os.environ.get("AGENTOS_KB_PARSE_MEMORY_MB") or DEFAULT_MEMORY_LIMIT_MB)
        return max(16, mb) * 1024 * 1024
    except ValueError:
        return DEFAULT_MEMORY_LIMIT_MB * 1024 * 1024


def get_parse_semaphore(limit: Optional[int] = None) -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    cap = max(1, limit) if limit is not None else max_concurrent_parses()
    entry = _SEMAPHORES.get(loop)
    if entry is None or entry[0] != cap:
        sem = asyncio.Semaphore(cap)
        _SEMAPHORES[loop] = (cap, sem)
        return sem
    return entry[1]


def _child_env() -> dict[str, str]:
    """Minimal environment for the parser child: no secrets, no AGENTOS_*, no PATH."""
    env: dict[str, str] = {
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if os.name == "nt":
        for k in ("SYSTEMROOT", "WINDIR", "PROCESSOR_ARCHITECTURE"):
            val = os.environ.get(k)
            if val:
                env[k] = val
    return env


def _apply_windows_job_memory_limit(process: Any, memory_bytes: int) -> None:
    if sys.platform != "win32" or memory_bytes <= 0:
        return
    job = getattr(process, "_job_object", None)
    if not job:
        return
    try:
        import win32job

        info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
        info["BasicLimitInformation"]["LimitFlags"] |= (
            win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | win32job.JOB_OBJECT_LIMIT_JOB_MEMORY
        )
        info["JobMemoryLimit"] = int(memory_bytes)
        win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
    except Exception:
        pass


async def _spawn_parse_process(script: Path, env: dict[str, str], errlog: Any, memory_bytes: int) -> Any:
    cwd = tempfile.gettempdir()
    if sys.platform == "win32":
        from mcp.os.win32.utilities import create_windows_process

        process = await create_windows_process(
            sys.executable,
            ["-I", str(script)],
            env=env,
            errlog=errlog,
            cwd=cwd,
        )
        _apply_windows_job_memory_limit(process, memory_bytes)
        return process
    process = await anyio.open_process(
        [sys.executable, "-I", str(script)],
        env=env,
        stderr=errlog,
        cwd=cwd,
        start_new_session=True,
    )
    _record_pgid(process)
    return process


async def parse_in_subprocess(
    filename: str,
    data: bytes,
    timeout_s: float = parsers.DEFAULT_TIMEOUT_S,
    *,
    memory_bytes: Optional[int] = None,
    max_stdout_bytes: int = MAX_STDOUT_BYTES,
    max_concurrency: Optional[int] = None,
) -> parsers.ParsedDocument:
    """Parse ``data`` in an isolated, killable child process under concurrency & memory limits."""
    sem = get_parse_semaphore(max_concurrency)
    mem_limit = parse_memory_limit_bytes() if memory_bytes is None else int(memory_bytes)
    payload = json.dumps({
        "filename": filename,
        "data_b64": base64.b64encode(data).decode("ascii"),
        "timeout_s": float(timeout_s),
        "memory_bytes": mem_limit,
    }).encode("utf-8")

    async with sem:
        errlog = open(os.devnull, "w")  # noqa: SIM115
        process: Any = None
        try:
            process = await _spawn_parse_process(_CHILD_SCRIPT, _child_env(), errlog, mem_limit)
            stdout_buf = bytearray()
            too_large = False

            async def _write_stdin() -> None:
                if process.stdin is None:
                    return
                try:
                    await process.stdin.send(payload)
                except (anyio.ClosedResourceError, anyio.BrokenResourceError, OSError):
                    pass
                finally:
                    try:
                        await process.stdin.aclose()
                    except Exception:
                        pass

            async def _read_stdout() -> None:
                nonlocal too_large
                if process.stdout is None:
                    return
                try:
                    while True:
                        chunk = await process.stdout.receive(65536)
                        if not chunk:
                            break
                        if len(stdout_buf) + len(chunk) > max_stdout_bytes:
                            too_large = True
                            await kill_process_tree(process, timeout_seconds=0.3)
                            return
                        stdout_buf.extend(chunk)
                except (anyio.EndOfStream, anyio.ClosedResourceError, anyio.BrokenResourceError, OSError):
                    pass

            async def _communicate() -> int:
                async with anyio.create_task_group() as tg:
                    tg.start_soon(_write_stdin)
                    tg.start_soon(_read_stdout)
                rc = await process.wait()
                return 0 if rc is None else int(rc)

            hard_timeout = max(0.05, float(timeout_s)) + 0.5
            try:
                rc = await asyncio.wait_for(_communicate(), timeout=hard_timeout)
            except (asyncio.TimeoutError, TimeoutError):
                await kill_process_tree(process, timeout_seconds=0.5)
                raise parsers.ParseTimeout(f"parsing took longer than {float(timeout_s):g} s") from None

            if too_large:
                raise parsers.ParseError("the parsed output exceeded the size limit")

            text = bytes(stdout_buf).decode("utf-8", errors="replace").strip()
            if not text:
                if rc != 0:
                    raise parsers.ParseError("the document could not be parsed (memory limit exceeded)")
                raise parsers.ParseError("the document could not be parsed")

            last_line = text.splitlines()[-1]
            try:
                res = json.loads(last_line)
            except ValueError as e:
                raise parsers.ParseError(f"the document could not be parsed ({type(e).__name__})") from None

            if not res.get("ok"):
                err_type = res.get("error_type")
                err_msg = str(res.get("error") or "the document could not be parsed")
                if err_type == "ParseTimeout":
                    raise parsers.ParseTimeout(err_msg)
                raise parsers.ParseError(err_msg)

            return parsers.ParsedDocument(
                type=str(res["type"]),
                pages=[(p, str(t)) for p, t in res.get("pages") or []],
                page_count=res.get("page_count"),
                hidden=[str(h) for h in (res.get("hidden") or [])],
                exfil=[str(x) for x in (res.get("exfil") or [])],
            )
        finally:
            if process is not None:
                with anyio.CancelScope(shield=True):
                    try:
                        await kill_process_tree(process, timeout_seconds=0.2)
                    except Exception:
                        pass
                    for stream_name in ("stdin", "stdout"):
                        s = getattr(process, stream_name, None)
                        if s is not None:
                            try:
                                await s.aclose()
                            except Exception:
                                pass
            errlog.close()
