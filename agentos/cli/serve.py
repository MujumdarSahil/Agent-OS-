"""Server launcher shared by ``agentos serve`` (5.5).

Keeps core ``agentos`` boundary intact: spawns ``uvicorn agentos_server.app:create_app --factory``
as a child process without importing ``agentos_server``, ``fastapi``, or ``uvicorn``.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Optional

from agentos.security.home_guard import RealHomeForbidden
from agentos.storage.locations import resolve_project_dir

IS_WINDOWS = os.name == "nt"


def _npm_cmd() -> Optional[str]:
    return shutil.which("npm.cmd" if IS_WINDOWS else "npm") or shutil.which("npm")


def _checkout_root() -> Optional[Path]:
    # Source checkout has ui/package.json next to agentos/
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "ui" / "package.json").is_file():
        return candidate
    return None


def _packaged_ui_exists() -> bool:
    spec = importlib.util.find_spec("agentos_server")
    if spec is None or not spec.submodule_search_locations:
        return False
    for loc in spec.submodule_search_locations:
        if (Path(loc) / "static" / "index.html").is_file():
            return True
    return False


def _ensure_ui_built(frontend_dir: Optional[Path], skip: bool) -> Optional[Path]:
    if frontend_dir is not None and (frontend_dir / "dist" / "index.html").is_file():
        return frontend_dir / "dist"
    if _packaged_ui_exists():
        return None  # create_app picks up agentos_server/static automatically
    if frontend_dir is None:
        return None
    npm = _npm_cmd()
    if skip or npm is None:
        print(
            "The web UI is not built, so only the API will be served. To build it, run:\n"
            f"  cd {frontend_dir}\n  npm install\n  npm run build\nthen start AgentOS again."
        )
        return None
    print("Building the web UI once (npm install + npm run build); this can take a few minutes...")
    if not (frontend_dir / "node_modules").exists():
        subprocess.run([npm, "install"], cwd=frontend_dir, check=True)
    subprocess.run([npm, "run", "build"], cwd=frontend_dir, check=True)
    dist = frontend_dir / "dist"
    return dist if (dist / "index.html").is_file() else None


def _attach_windows_job(proc: subprocess.Popen) -> None:
    if not IS_WINDOWS:
        return
    try:
        import win32api
        import win32con
        import win32job

        job = win32job.CreateJobObject(None, "")
        info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
        info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
        handle = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, proc.pid)
        try:
            win32job.AssignProcessToJobObject(job, handle)
            proc._agentos_job = job  # keep handle alive for proc lifetime
        finally:
            win32api.CloseHandle(handle)
    except Exception:
        pass


def _spawn(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.Popen:
    if IS_WINDOWS:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        _attach_windows_job(p)
        return p
    return subprocess.Popen(cmd, cwd=cwd, env=env, start_new_session=True)


def _stop(proc: subprocess.Popen, timeout: float = 8.0) -> None:
    if proc.poll() is not None:
        return
    try:
        if IS_WINDOWS:
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        proc.wait(timeout=timeout)
    except Exception:
        pass
    if proc.poll() is None:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
        proc.wait(timeout=5)


def _wait_for_health(port: int, procs: list[subprocess.Popen], timeout: float = 120.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(p.poll() is not None for p in procs):
            return False
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def _interrupt(*_args) -> None:
    raise KeyboardInterrupt()


def run_serve(
    *,
    project: Optional[str] = None,
    backend_port: int = 8000,
    frontend_port: int = 5173,
    host: str = "127.0.0.1",
    dev: bool = False,
    prod: bool = False,  # noqa: ARG001 - kept for parity with main.py
    no_worker: bool = False,
    no_browser: bool = False,
    skip_ui_build: bool = False,
) -> int:
    if project and not os.path.isdir(os.path.abspath(project)):
        print(f"ERROR: Project path does not exist: {os.path.abspath(project)}", file=sys.stderr)
        return 1
    try:
        resolved_project = resolve_project_dir(project, create_default=True)
    except RealHomeForbidden as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    cfg_file = Path(resolved_project) / "agentos.config.yaml"
    if not cfg_file.exists():
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        cfg_file.write_text("preferred_tags: []\n", encoding="utf-8")

    env = dict(os.environ)
    env["AGENTOS_PROJECT"] = resolved_project
    env["AGENTOS_PORT"] = str(backend_port)
    if not no_worker:
        env.setdefault("AGENTOS_INPROCESS_WORKER", "1")
    else:
        env.pop("AGENTOS_INPROCESS_WORKER", None)

    checkout = _checkout_root()
    frontend_dir = (checkout / "ui") if checkout is not None else None
    ui_port = backend_port
    if dev:
        if frontend_dir is None:
            print("ERROR: --dev requires a source checkout with ui/ directory.", file=sys.stderr)
            return 1
        env["AGENTOS_DEV"] = "1"
        ui_port = frontend_port
    else:
        dist = _ensure_ui_built(frontend_dir, skip_ui_build)
        if dist is not None:
            env["AGENTOS_UI_DIST"] = str(dist)

    if IS_WINDOWS and hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _interrupt)
    signal.signal(signal.SIGTERM, _interrupt)

    cwd = checkout if checkout is not None else Path(resolved_project)
    procs: list[subprocess.Popen] = []
    try:
        backend_cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "agentos_server.app:create_app",
            "--factory",
            "--host",
            host,
            "--port",
            str(backend_port),
        ]
        procs.append(_spawn(backend_cmd, cwd, env))
        if dev and frontend_dir is not None:
            npm = _npm_cmd()
            if npm is None:
                print("ERROR: --dev needs npm (Node.js 20.19+ or 22.12+).", file=sys.stderr)
                return 1
            procs.append(_spawn([npm, "run", "dev", "--", "--port", str(frontend_port), "--strictPort"], frontend_dir, env))

        if not _wait_for_health(backend_port, procs):
            print("ERROR: the backend did not start; see the output above.", file=sys.stderr)
            return 1

        url = f"http://localhost:{ui_port}/"
        print("\nAgentOS is running.")
        print(f"  Project: {resolved_project}")
        print(f"  Worker:  {'off (--no-worker)' if no_worker else 'on (in-process)'}")
        print(f"  Open:    {url}")
        print("Press Ctrl+C to stop.\n", flush=True)
        if not no_browser:
            webbrowser.open(url)
        while all(p.poll() is None for p in procs):
            time.sleep(0.5)
        print("A server process exited; shutting down.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopping AgentOS...", flush=True)
        return 0
    finally:
        for p in reversed(procs):
            _stop(p)
        print("AgentOS stopped.", flush=True)
