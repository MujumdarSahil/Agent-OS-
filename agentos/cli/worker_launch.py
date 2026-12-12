"""6.6-pre: start ``python -m agentos_server.worker`` as a child process (keeps the core/server boundary).

The container entrypoint execs the module directly (PID 1 gets SIGTERM). Started from ``agentos worker``,
SIGTERM / SIGINT received by this process are forwarded to the child, which then runs its grace period.
"""
from __future__ import annotations

import signal
import subprocess
import sys
from typing import Any, Optional


def worker_command(project: Optional[str], grace: Optional[float]) -> list[str]:
    cmd = [sys.executable, "-m", "agentos_server.worker"]
    if project:
        cmd += ["--project", project]
    if grace is not None:
        cmd += ["--grace", str(grace)]
    return cmd


def run_worker_process(project: Optional[str], grace: Optional[float]) -> int:
    proc = subprocess.Popen(worker_command(project, grace))
    previous: dict[int, Any] = {}

    def _forward(signum: int, _frame: Any) -> None:
        try:
            proc.send_signal(signum)
        except (OSError, ValueError):
            pass

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[sig] = signal.signal(sig, _forward)
        except (OSError, ValueError):  # not the main thread / unsupported on this platform
            pass
    try:
        while True:
            try:
                return proc.wait()
            except KeyboardInterrupt:  # Windows console: Ctrl+C already reached the child; keep waiting
                continue
    finally:
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler)
            except (OSError, ValueError):
                pass
