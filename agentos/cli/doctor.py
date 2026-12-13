"""System diagnostics for ``agentos doctor`` (5.5).

Checks Python version, port availability, storage reachability, vault decryption with the
master key, configured provider keys (NAMES ONLY, never values), sandbox backend, Ollama
reachability, offline mode, and pending schema migrations.
"""

from __future__ import annotations

import os
import socket
import sys
from pathlib import Path
from typing import Any, Optional

from agentos.storage.locations import data_dir, describe_data_location, mongo_settings, open_app_storage, resolve_project_dir
from agentos.security.offline_check import run_offline_startup_self_check
from agentos.storage.system_settings import is_offline_mode
from agentos.integrations.llm.provider_registry import PROVIDER_REGISTRY
from agentos.integrations.llm.router_factory import check_ollama_reachable
from agentos.storage.migrations import check_migrations
from agentos.security.sandbox import SandboxService
from agentos.security.vault import MasterKey, Vault, VaultError, VaultFileError, decrypt_secret, default_master_key_path, verify_vault_file
from agentos.storage.file import JsonFileMapRepository, default_vault_path
from agentos.storage.models import EncryptedSecretRecord


def _check_port_free(port: int, host: str = "127.0.0.1") -> tuple[str, str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return "ok", f"port {port} on {host} is free"
        except OSError as e:
            return "warn", f"port {port} on {host} is in use or unavailable ({e})"


def _configured_provider_key_names(vault_names: set[str]) -> list[str]:
    names: set[str] = set()
    wanted_env = {str(p["api_key_env"]) for p in PROVIDER_REGISTRY if p.get("api_key_env")}
    for env_name in wanted_env:
        if os.environ.get(env_name, "").strip():
            names.add(env_name)
    for vname in vault_names:
        if vname in wanted_env or vname.endswith("_API_KEY"):
            names.add(vname)
    return sorted(names)


async def run_doctor(project: Optional[str] = None, port: int = 8000) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    # 1. Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 11):
        checks.append({"name": "python", "status": "ok", "detail": f"Python {py_ver} (>= 3.11)"})
    else:
        checks.append({"name": "python", "status": "fail", "detail": f"Python {py_ver} is below required >= 3.11"})

    # 2. Port free
    p_status, p_detail = _check_port_free(port)
    checks.append({"name": "port", "status": p_status, "detail": p_detail})

    # 3. Storage reachable
    project_dir = resolve_project_dir(project)
    storage: Any = None
    storage_ok = False
    try:
        m = mongo_settings()
        if m is not None:
            storage = await open_app_storage(project_dir)
            checks.append({"name": "storage", "status": "ok", "detail": f"reachable ({describe_data_location(project_dir)})"})
            storage_ok = True
        else:
            pdir = Path(project_dir)
            if not pdir.exists():
                checks.append({"name": "storage", "status": "fail", "detail": f"project directory does not exist: {pdir}"})
            elif not os.access(pdir, os.W_OK | os.R_OK):
                checks.append({"name": "storage", "status": "fail", "detail": f"project directory is not readable/writable: {pdir}"})
            else:
                storage = await open_app_storage(project_dir)
                checks.append({"name": "storage", "status": "ok", "detail": f"reachable ({describe_data_location(project_dir)})"})
                storage_ok = True
    except Exception as e:
        checks.append({"name": "storage", "status": "fail", "detail": f"storage unreachable: {type(e).__name__}: {e}"})

    # Redis check if configured
    redis_uri = os.environ.get("AGENTOS_REDIS_URI") or os.environ.get("AGENTOS_REDIS_URL")
    if redis_uri:
        try:
            import redis.asyncio as aioredis

            rclient = aioredis.from_url(redis_uri)
            try:
                await rclient.ping()
                checks.append({"name": "redis", "status": "ok", "detail": "Redis reachable"})
            finally:
                await rclient.aclose()
        except Exception as e:
            checks.append({"name": "redis", "status": "fail", "detail": f"Redis unreachable ({type(e).__name__})"})

    # 4. Vault readable with master key
    vault_names: set[str] = set()
    try:
        mk_env = bool(os.environ.get("AGENTOS_MASTER_KEY"))
        mk_path = default_master_key_path() if not mk_env else None
        if storage is None:
            checks.append({"name": "vault", "status": "warn", "detail": "skipped (storage unavailable)"})
        else:
            creds = storage.credentials
            if isinstance(creds, JsonFileMapRepository):
                vpath = creds.path
                if not vpath.exists():
                    if mk_env or (mk_path and mk_path.exists()):
                        MasterKey.load(create=False)
                        checks.append({"name": "vault", "status": "ok", "detail": f"master key valid; vault not yet created ({vpath})"})
                    else:
                        checks.append({"name": "vault", "status": "warn", "detail": "vault and master key not initialized yet (run 'agentos init')"})
                else:
                    mk = MasterKey.load(create=False)
                    count = verify_vault_file(vpath, mk)
                    vault_names = {info.name for info in await Vault(creds, mk).list()}
                    checks.append({"name": "vault", "status": "ok", "detail": f"readable ({count} secret(s), key {mk.key_id})"})
            else:
                records = await creds.list()
                if records:
                    mk = MasterKey.load(create=False)
                    for rec in records:
                        decrypt_secret(mk, EncryptedSecretRecord.model_validate(rec))
                    vault_names = {r.name for r in records}
                    checks.append({"name": "vault", "status": "ok", "detail": f"readable ({len(records)} secret(s), key {mk.key_id})"})
                else:
                    if mk_env or (mk_path and mk_path.exists()):
                        mk = MasterKey.load(create=False)
                        checks.append({"name": "vault", "status": "ok", "detail": f"master key valid ({mk.key_id}); 0 secrets stored"})
                    else:
                        checks.append({"name": "vault", "status": "warn", "detail": "0 secrets stored; master key not created yet"})
    except (VaultError, VaultFileError, Exception) as e:
        checks.append({"name": "vault", "status": "fail", "detail": f"vault check failed: {e}"})

    # 5. Provider keys configured (NAMES ONLY, never values)
    key_names = _configured_provider_key_names(vault_names)
    checks.append({
        "name": "providers",
        "status": "ok" if key_names else "info",
        "detail": f"configured key names: {', '.join(key_names)}" if key_names else "no cloud provider keys configured (MOCK mode or local Ollama)",
        "keys": key_names,
    })

    # 6. Sandbox backend
    try:
        sb = SandboxService(data_dir()).status()
        py_ok = bool((sb.get("effective") or {}).get("python"))
        checks.append({"name": "sandbox", "status": "ok" if py_ok else "warn", "detail": sb.get("summary", "unknown")})
    except Exception as e:
        checks.append({"name": "sandbox", "status": "warn", "detail": f"sandbox check error: {type(e).__name__}"})

    # 7. Ollama reachability
    try:
        check_ollama_reachable.cache_clear()
        reachable = check_ollama_reachable(timeout=0.5)
        checks.append({
            "name": "ollama",
            "status": "ok" if reachable else "info",
            "detail": "reachable" if reachable else "not reachable",
        })
    except Exception:
        checks.append({"name": "ollama", "status": "info", "detail": "not reachable"})

    # 8. Offline mode
    offline = is_offline_mode()
    if offline:
        info = run_offline_startup_self_check()
        local_list = ", ".join(info.get("permitted_local_providers") or []) or "none"
        checks.append({"name": "offline_mode", "status": "ok", "detail": f"enabled (local providers: {local_list})"})
    else:
        checks.append({"name": "offline_mode", "status": "ok", "detail": "disabled"})

    # 9. Pending migrations
    if storage is not None and storage_ok:
        try:
            plan = await check_migrations(storage)
            if plan.fresh_install:
                checks.append({"name": "migrations", "status": "ok", "detail": "fresh install (no pending migrations)"})
            elif plan.has_pending:
                names = ", ".join(name for _, name, _, _ in plan.pending)
                is_mongo = getattr(storage, "backend", "file") == "mongo"
                checks.append({
                    "name": "migrations",
                    "status": "fail" if is_mongo else "warn",
                    "detail": f"pending v{plan.current_version} -> v{plan.latest_version}: {names} (run 'agentos migrate')",
                })
            else:
                checks.append({"name": "migrations", "status": "ok", "detail": f"up to date (schema v{plan.current_version})"})
        except Exception as e:
            checks.append({"name": "migrations", "status": "fail", "detail": f"migration check failed: {e}"})
    else:
        checks.append({"name": "migrations", "status": "warn", "detail": "skipped (storage unavailable)"})

    # 10. 5.1 OAuth connections: name and status only (never an account, scope, token or secret)
    if storage is not None and storage_ok:
        try:
            from agentos.integrations.oauth.store import oauth_store_for

            conns = [c for c in await oauth_store_for(storage).list_connections() if c.status != "revoked"]
            if not conns:
                checks.append({"name": "oauth_connections", "status": "info", "detail": "none"})
            else:
                bad = [c for c in conns if c.status != "active"]
                detail = ", ".join(f"{c.name}: {c.status}" for c in conns[:20])
                if offline:
                    detail += " (offline mode: OAuth providers are public endpoints and are refused)"
                checks.append({"name": "oauth_connections", "status": "warn" if bad or offline else "ok",
                               "detail": detail})
        except Exception as e:
            checks.append({"name": "oauth_connections", "status": "warn", "detail": f"check failed: {type(e).__name__}"})

    if storage is not None:
        await storage.close()

    # 6.6-pre: server mode (AGENTOS_PUBLIC_URL): mode, allowed hosts, misconfiguration by name only
    from agentos.core.server_mode import describe as _describe_server_mode

    sm = _describe_server_mode()
    if sm["mode"] == "local":
        checks.append({"name": "server_mode", "status": "info",
                       "detail": "local mode (AGENTOS_PUBLIC_URL unset): allowed hosts localhost, 127.0.0.1"})
    elif sm["problems"]:
        checks.append({"name": "server_mode", "status": "fail",
                       "detail": "server mode misconfigured, the server refuses to start: " + "; ".join(sm["problems"])})
    else:
        checks.append({"name": "server_mode", "status": "ok",
                       "detail": f"server mode: public URL {sm['public_url']}; allowed hosts "
                                 f"{', '.join(sm['allowed_hosts'])}; trusted proxies: {sm['trusted_proxies']} "
                                 f"entr{'y' if sm['trusted_proxies'] == 1 else 'ies'}; HSTS {'on' if sm['hsts'] else 'off'}"})
    res_server_mode = {k: sm[k] for k in ("mode", "allowed_hosts", "problems")}

    ok = all(c["status"] != "fail" for c in checks)
    return {"ok": ok, "project": project_dir, "checks": checks, "server_mode": res_server_mode}
