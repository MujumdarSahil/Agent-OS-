"""5.2 D9: Slack Socket Mode for local-first installs with no public URL. Outbound WebSocket ONLY.

apps.connections.open (vault app-level token, through OAuthHttp: offline mode refused) -> a wss:// URL on Slack ->
for every envelope: ack it, and pass an ``interactive`` payload to the SAME handler the HTTP transport uses
(agentos_server/approvals/slack.py ``handle_payload``). Reconnect with exponential backoff (1 s .. 60 s, jitter).
Started only when an admin enabled it (Slack config ``socket_mode``) and stopped at shutdown: no leftover task.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
from typing import Any, Optional
from urllib.parse import urlsplit

from starlette.requests import Request

logger = logging.getLogger(__name__)

OPEN_URL = "https://slack.com/api/apps.connections.open"
BACKOFF_MIN_S = 1.0
BACKOFF_MAX_S = 60.0


class SocketModeError(Exception):
    pass


def synthetic_request(app: Any) -> Request:
    """decide() and audit need ``request.app``; Socket Mode has no HTTP request (no principal, no headers)."""
    return Request({"type": "http", "app": app, "method": "POST", "path": "/slack/socket-mode", "headers": [],
                    "query_string": b"", "state": {}})


class SocketModeClient:
    def __init__(self, app: Any, *, connect: Any = None, allow_test_url: bool = False) -> None:
        self.app = app
        self._connect = connect
        self.allow_test_url = allow_test_url  # tests only: a ws://127.0.0.1 fake instead of wss://*.slack.com
        self._task: Optional[asyncio.Task[None]] = None
        self._stop = asyncio.Event()
        self.connected = asyncio.Event()
        self.handled = 0
        self.attempts = 0

    def start(self) -> None:
        if self._task is None:
            self._stop.clear()
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None

    async def open_url(self) -> str:
        from agentos.integrations.approvals.models import APP_TOKEN_NAME
        from agentos.integrations.approvals.store import approval_store_for
        from agentos.storage.system_settings import is_offline_mode

        if is_offline_mode():
            raise SocketModeError("offline mode: Slack Socket Mode is refused (public endpoint)")
        state = self.app.state
        cfg = await approval_store_for(state.storage).slack_config()
        if not cfg.socket_mode or not cfg.app_token_ref:
            raise SocketModeError("Socket Mode is not enabled")
        token = await state.vault.reveal(cfg.app_token_ref or APP_TOKEN_NAME)
        resp = await state.oauth.http.request("POST", OPEN_URL, headers={"Authorization": f"Bearer {token}"})
        data = resp.json() if resp.status == 200 else None
        if not isinstance(data, dict) or not data.get("ok") or not isinstance(data.get("url"), str):
            raise SocketModeError("apps.connections.open failed")
        url = data["url"]
        p = urlsplit(url)
        host = (p.hostname or "").lower()
        if not (p.scheme == "wss" and (host == "slack.com" or host.endswith(".slack.com"))):
            if not (self.allow_test_url and p.scheme == "ws" and host == "127.0.0.1"):
                raise SocketModeError("Socket Mode URL is not a wss://*.slack.com URL")
        return url

    async def _run(self) -> None:
        delay = BACKOFF_MIN_S
        while not self._stop.is_set():
            self.attempts += 1
            try:
                url = await self.open_url()
                await self._session(url)
                delay = BACKOFF_MIN_S  # a clean session resets the backoff
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.warning("Slack Socket Mode: %s", e if isinstance(e, SocketModeError) else type(e).__name__)
            self.connected.clear()
            if self._stop.is_set():
                return
            await asyncio.sleep(delay * (0.5 + random.random() / 2))
            delay = min(delay * 2, BACKOFF_MAX_S)

    async def _session(self, url: str) -> None:
        from agentos_server.approvals.slack import handle_payload

        connect = self._connect
        if connect is None:
            import websockets

            connect = websockets.connect
        async with connect(url, max_size=MAX_FRAME) as ws:
            self.connected.set()
            async for raw in ws:
                try:
                    env = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(env, dict):
                    continue
                if env.get("type") == "disconnect":
                    return
                eid = env.get("envelope_id")
                if not isinstance(eid, str):
                    continue
                reply: dict[str, Any] = {"envelope_id": eid}
                if env.get("type") == "interactive":
                    reply["payload"] = await handle_payload(synthetic_request(self.app), env.get("payload"))
                    self.handled += 1
                await ws.send(json.dumps(reply))


MAX_FRAME = 64 * 1024


def _sockets(app: Any) -> dict[str, Any]:
    d = getattr(app.state, "slack_sockets", None)
    if d is None:
        d = {}
        app.state.slack_sockets = d
    return d


def _publish(app: Any) -> None:
    """``app.state.slack_socket`` stays the "default" workspace's client (5.2 callers and tests read it)."""
    app.state.slack_socket = _sockets(app).get("default")


def socket_for_current(app: Any) -> Any:
    from agentos.security.workspaces.context import current_workspace

    return _sockets(app).get(current_workspace())


async def start_socket_mode(app: Any) -> None:
    """Start the BOUND workspace's client when its Slack config enables Socket Mode with an app token (never
    raises). 6.5: one client per workspace, created while bound, so its task (and every interaction it handles)
    stays in that workspace; its app token comes from that workspace's vault."""
    from agentos.security.workspaces.context import current_workspace

    ws = current_workspace()
    try:
        from agentos.integrations.approvals.store import approval_store_for
        from agentos.storage.system_settings import is_offline_mode

        cfg = await approval_store_for(app.state.storage).slack_config()
        if cfg.socket_mode and cfg.app_token_ref and not is_offline_mode():
            client = SocketModeClient(app, allow_test_url=bool(getattr(app.state, "slack_socket_test_url", False)))
            client.start()
            _sockets(app)[ws] = client
            _publish(app)
            return
    except Exception as e:
        logger.warning("Slack Socket Mode could not start (workspace %s): %s", ws, type(e).__name__)
    _sockets(app).pop(ws, None)
    _publish(app)


async def stop_socket_mode(app: Any, *, all_workspaces: bool = False) -> None:
    """Stop the bound workspace's client (``all_workspaces``: every client, at shutdown)."""
    from agentos.security.workspaces.context import current_workspace

    socks = _sockets(app)
    for ws in (list(socks) if all_workspaces else [current_workspace()]):
        client = socks.pop(ws, None)
        if client is not None:
            await client.stop()
    _publish(app)
