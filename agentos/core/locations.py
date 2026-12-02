"""Where AgentOS keeps its data: ONE resolver shared by the launcher (main.py), the server and the CLI (3.5 Part 0b).

Before 3.5 the CLI (``agentos users create-admin``) and the server could pick different locations, so an admin
created with the CLI was invisible to the server ("No users yet").

- Project folder: ``--project``, else ``AGENTOS_PROJECT`` (main.py always sets it for the server), else the current
  folder when it has ``agentos.config.yaml``, else the default workspace ``~/.agentos/workspace``.
- Storage: MongoDB iff ``AGENTOS_MONGO_URI`` is set (database ``AGENTOS_MONGO_DB``, default ``agentos``), else
  file storage in the project folder. This is the server's rule; the CLI follows it.
- Data dir (sandbox runtime, per-run sandbox workspaces): ``AGENTOS_DATA_DIR``, else ``~/.agentos/data``.

Every path goes through the real-home guard (``AGENTOS_FORBID_REAL_HOME``).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, unquote

from agentos.core.home_guard import check_path, checked

CONFIG_FILE = "agentos.config.yaml"

# --- connection-string redaction (Mongo URI leak fix) ----------------------------------------------------------
# A connection string such as AGENTOS_MONGO_URI / AGENTOS_REDIS_URI carries credentials in its userinfo
# (``scheme://user:password@host``). Use these helpers whenever a URI, or an exception text that may echo one,
# goes into a log, an exception message, a report or an API response.

_MASK = "***"
# scheme://userinfo@ inside free text; the userinfo stops at whitespace, quotes or a path/query delimiter
_TEXT_USERINFO_RE = re.compile(r"(?P<scheme>\b[A-Za-z][A-Za-z0-9+.\-]*://)[^\s/?#'\"<>]*@")
# query parameters whose name says they hold a secret (e.g. tlsCertificateKeyFilePassword)
_SECRET_QUERY_RE = re.compile(r"(?i)(?P<key>[?&][^=&#\s]*(?:password|passwd|pwd|secret|token)[^=&#\s]*=)[^&#\s]*")


def _split_userinfo(uri: str) -> tuple[str, Optional[str], str]:
    """(scheme incl. '://' or '', userinfo or None, rest after the '@'). Over-masks rather than under-masks:
    the userinfo runs to the LAST '@' before the query, so an unescaped '@' or '/' in a password stays hidden."""
    scheme, sep, rest = uri.partition("://")
    if not sep:
        scheme, rest = "", uri
    else:
        scheme = scheme + sep
    head, qsep, query = rest.partition("?")
    at = head.rfind("@")
    if at < 0:
        return scheme, None, rest
    return scheme, head[:at], head[at + 1:] + qsep + query


def redact_uri(uri: Optional[str]) -> str:
    """``mongodb://user:pw@host:27017/db?x=y`` -> ``mongodb://***@host:27017/db?x=y`` (also ``mongodb+srv://``,
    multi-host, redis, ...). Secret-named query values are masked too. Hosts, ports, db and options stay visible."""
    if not uri:
        return ""
    scheme, userinfo, rest = _split_userinfo(str(uri))
    out = scheme + (f"{_MASK}@" if userinfo is not None else "") + rest
    return _SECRET_QUERY_RE.sub(lambda m: m.group("key") + _MASK, out)


def redact_secrets(text: Any, *uris: Optional[str]) -> str:
    """Mask credentials in free text (e.g. ``str(exc)``): every ``scheme://userinfo@`` in it, secret-named query
    values, and the literal password of each given URI (raw, percent-decoded and percent-encoded forms)."""
    out = str(text)
    out = _TEXT_USERINFO_RE.sub(lambda m: m.group("scheme") + _MASK + "@", out)
    out = _SECRET_QUERY_RE.sub(lambda m: m.group("key") + _MASK, out)
    for uri in uris:
        if not uri:
            continue
        _, userinfo, _ = _split_userinfo(str(uri))
        if not userinfo or ":" not in userinfo:
            continue
        password = userinfo.split(":", 1)[1]
        forms = {password, unquote(password), quote(unquote(password), safe="")}
        for form in sorted((f for f in forms if f), key=len, reverse=True):
            out = out.replace(form, _MASK)
    return out


def default_workspace() -> Path:
    return Path.home() / ".agentos" / "workspace"


def resolve_project_dir(project_arg: Optional[str] = None, create_default: bool = False) -> str:
    """The project folder, resolved exactly like the launcher does for the server."""
    if project_arg:
        path = os.path.abspath(project_arg)
    elif os.environ.get("AGENTOS_PROJECT"):
        path = os.path.abspath(os.environ["AGENTOS_PROJECT"])
    elif os.path.exists(os.path.join(os.getcwd(), CONFIG_FILE)):
        path = os.getcwd()
    else:
        ws = checked(default_workspace(), "default workspace")
        if create_default:
            ws.mkdir(parents=True, exist_ok=True)
            cfg = ws / CONFIG_FILE
            if not cfg.exists():
                cfg.write_text("preferred_tags: []\n", encoding="utf-8")
        path = str(ws)
    check_path(path, "project folder")
    return path


def mongo_settings() -> Optional[tuple[str, str]]:
    """(uri, db name) when Platform (Mongo) storage is configured, else None."""
    uri = os.environ.get("AGENTOS_MONGO_URI")
    if not uri:
        return None
    from agentos.storage.mongo import DEFAULT_DB

    return uri, os.environ.get("AGENTOS_MONGO_DB") or DEFAULT_DB


def describe_data_location(project_dir: str) -> str:
    """Human-readable data location: a path or a Mongo database name (never the URI: it may hold credentials)."""
    m = mongo_settings()
    if m is not None:
        return f"MongoDB database {m[1]!r} (AGENTOS_MONGO_URI is set)"
    return f"{project_dir} (file storage)"


async def open_app_storage(project_dir: str) -> Any:
    """The storage the server uses for this project: Mongo iff AGENTOS_MONGO_URI, else file storage."""
    m = mongo_settings()
    if m is not None:
        from agentos.storage.mongo import open_mongo_storage

        return await open_mongo_storage(m[0], m[1])
    from agentos.storage.file import open_file_storage

    return open_file_storage(project_dir)


def data_dir() -> Path:
    """AgentOS data dir (not inside a project): sandbox runtime cache and per-run sandbox workspaces."""
    raw = os.environ.get("AGENTOS_DATA_DIR")
    return checked(Path(raw) if raw else Path.home() / ".agentos" / "data", "data dir")
