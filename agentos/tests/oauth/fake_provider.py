"""5.1 local fake OAuth provider (loopback only). No real provider is contacted by any test or CI job.

Paths mirror the real URLs with the host as the first segment: ``https://oauth2.googleapis.com/token`` is served
at ``http://127.0.0.1:<port>/oauth2.googleapis.com/token`` (OAuthHttp.rewrite does the mapping).

Implements, with the checks the real providers make:
- authorize: client_id known, redirect_uri recorded with the code, PKCE challenge (S256) recorded; 302 to
  redirect_uri with code + state (``grant`` overrides the granted scopes to simulate a user who unticks some)
- token: authorization_code (single-use code, client secret, SAME redirect_uri, PKCE verifier) and refresh_token
  (rotation: the old refresh token dies; ``fail_refresh`` -> 400 invalid_grant)
- revoke (Google, Slack auth.revoke, GitHub grant), userinfo (Google, Graph /me, GitHub /user)
- Gmail: messages/send, profile, history, messages/{id}, attachments; Slack: oauth.v2.access, chat.postMessage
- Microsoft Graph: sendMail, inbox delta; GitHub: issues, comments; a generic API host (Part B)
``calls`` counts requests per "host/path" (tests assert e.g. exactly one token call).
Canary values are obviously fake (no real provider token prefixes, so secret scanners do not flag them).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urlsplit

CANARY_ACCESS = "CANARYTOKEN-ACCESS-5f1c0e7d2a9b4c3e"
CANARY_REFRESH = "CANARYTOKEN-REFRESH-8e2d4b6a1c3f5e7d"
CANARY_CLIENT_SECRET = "CANARYTOKEN-CLIENTSECRET-77aa31"


class FakeProvider:
    def __init__(self) -> None:
        self.clients: dict[str, str] = {}
        self.codes: dict[str, dict[str, Any]] = {}
        self.access: dict[str, dict[str, Any]] = {}
        self.refresh: dict[str, dict[str, Any]] = {}
        self.revoked: set[str] = set()
        self.calls: Counter[str] = Counter()
        self.grant: Optional[list[str]] = None  # scopes the "user" grants (None = all requested)
        self.fail_refresh = False
        self.token_delay_s = 0.0
        self.expires_in = 3600
        self.next_access: list[str] = []  # tokens to hand out next (canary tests)
        self.next_refresh: list[str] = []
        self.account = "alice@corp.local"
        self.gmail_sent: list[dict[str, Any]] = []
        self.gmail_history_id = 1000
        self.gmail_inbox: list[dict[str, Any]] = []
        self.slack_posts: list[dict[str, Any]] = []
        self.slack_updates: list[dict[str, Any]] = []  # 5.2
        self.slack_ephemeral: list[dict[str, Any]] = []
        self.slack_user = "U0ALICE1"  # 5.2: identity returned by openid.connect.userInfo
        self.slack_team = "T1"
        self.app_level_token = "CANARY-APPLEVEL-xapp-5f2"  # 5.2 Socket Mode (obviously fake)
        self.socket_url = ""
        self.graph_sent: list[dict[str, Any]] = []
        self.graph_inbox: list[dict[str, Any]] = []
        self.github_issues: list[dict[str, Any]] = []
        self.redirect_to: Optional[str] = None  # an API endpoint answers 302 to this URL (redirect tests)
        self.seen_auth_headers: list[tuple[str, Optional[str]]] = []
        self._lock = threading.Lock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> "FakeProvider":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def rewrite(self, url: str) -> str:
        return re.sub(r"^https://([^/]+)", lambda m: f"{self.base}/{m.group(1)}", url)

    # ------------------------------------------------------------------ helpers used by tests
    def authorize(self, authorize_url: str, *, tamper_redirect: Optional[str] = None) -> str:
        """What the user's browser does: open the authorize URL, get the 302 Location (the callback URL)."""
        import httpx

        url = authorize_url
        if tamper_redirect is not None:
            parts = urlsplit(url)
            q = {k: v[0] for k, v in parse_qs(parts.query).items()}
            q["redirect_uri"] = tamper_redirect
            url = f"{parts.scheme}://{parts.netloc}{parts.path}?{urlencode(q)}"
        r = httpx.get(url, follow_redirects=False, timeout=5, trust_env=False)
        assert r.status_code == 302, r.text
        return r.headers["location"]

    def add_gmail_message(self, *, sender: str, subject: str, body: str,
                          attachments: Optional[list[tuple[str, bytes]]] = None) -> str:
        with self._lock:
            self.gmail_history_id += 1
            mid = f"m{self.gmail_history_id}"
            self.gmail_inbox.append({"id": mid, "history_id": self.gmail_history_id, "from": sender,
                                     "subject": subject, "body": body, "attachments": attachments or []})
            return mid

    # ------------------------------------------------------------------ token issuing
    def _issue(self, client_id: str, scopes: list[str], provider: str) -> dict[str, Any]:
        at = self.next_access.pop(0) if self.next_access else "at-" + secrets.token_hex(16)
        rt = self.next_refresh.pop(0) if self.next_refresh else "rt-" + secrets.token_hex(16)
        self.access[at] = {"client_id": client_id, "scopes": scopes, "exp": time.time() + self.expires_in,
                           "provider": provider}
        self.refresh[rt] = {"client_id": client_id, "scopes": scopes, "provider": provider}
        return {"access_token": at, "refresh_token": rt, "expires_in": self.expires_in, "token_type": "Bearer",
                "scope": " ".join(scopes)}

    def _bearer(self, headers: Any, need: Optional[str] = None) -> Optional[dict[str, Any]]:
        auth = headers.get("Authorization") or ""
        tok = auth[7:] if auth.startswith("Bearer ") else ""
        info = self.access.get(tok)
        if info is None or tok in self.revoked or info["exp"] < time.time():
            return None
        if need and need not in info["scopes"]:
            return None
        return info

    # ------------------------------------------------------------------ HTTP
    def _handler(self) -> Any:
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:  # quiet
                return

            def _send(self, status: int, body: Any = None, headers: Optional[dict[str, str]] = None) -> None:
                data = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _body(self) -> dict[str, Any]:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                if "json" in (self.headers.get("Content-Type") or ""):
                    return json.loads(raw or b"{}")
                return {k: v[0] for k, v in parse_qs(raw.decode()).items()}

            def do_GET(self) -> None:
                fake._route(self, "GET")

            def do_POST(self) -> None:
                fake._route(self, "POST")

            def do_DELETE(self) -> None:
                fake._route(self, "DELETE")

        return H

    def _route(self, h: Any, method: str) -> None:  # noqa: C901 - one table of fake endpoints
        parts = urlsplit(h.path)
        path = parts.path.lstrip("/")
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        key = re.sub(r"/m\d+(/|$)", r"/{id}\1", path)
        with self._lock:
            self.calls[key] += 1
            self.seen_auth_headers.append((path, h.headers.get("Authorization")))
        if self.redirect_to and method == "GET" and path.startswith("api.example-saas.com/"):
            return h._send(302, headers={"Location": self.redirect_to})
        form = h._body() if method in ("POST", "DELETE") else {}

        # ---------- authorize (browser)
        if path.endswith(("o/oauth2/v2/auth", "oauth/v2/authorize", "login/oauth/authorize", "oauth2/v2.0/authorize", "openid/connect/authorize",
                          "auth.example-saas.com/authorize")):
            cid = q.get("client_id", "")
            if cid not in self.clients:
                return h._send(400, {"error": "invalid_client"})
            if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
                return h._send(400, {"error": "invalid_request", "error_description": "PKCE required"})
            sep = "," if "slack.com" in path else " "
            requested = [s for s in q.get("scope", "").split(sep) if s]
            granted = requested if self.grant is None else [s for s in requested if s in self.grant]
            code = "code-" + secrets.token_hex(12)
            self.codes[code] = {"client_id": cid, "redirect_uri": q.get("redirect_uri"), "scopes": granted,
                                "challenge": q.get("code_challenge"), "used": False}
            loc = f"{q.get('redirect_uri')}?{urlencode({'code': code, 'state': q.get('state', '')})}"
            return h._send(302, headers={"Location": loc})

        # ---------- token
        if path.endswith(("oauth2.googleapis.com/token", "api/oauth.v2.access", "login/oauth/access_token",
                          "oauth2/v2.0/token", "auth.example-saas.com/token",
                          "api/openid.connect.token")):
            if self.token_delay_s:
                time.sleep(self.token_delay_s)
            provider = "slack" if "slack.com" in path else "other"
            cid = form.get("client_id", "")
            if self.clients.get(cid) != form.get("client_secret"):
                return h._send(401, {"error": "invalid_client"})
            if form.get("grant_type") == "authorization_code":
                c = self.codes.get(form.get("code", ""))
                if c is None or c["used"] or c["client_id"] != cid:
                    return h._send(400, {"error": "invalid_grant"})
                c["used"] = True
                if c["redirect_uri"] != form.get("redirect_uri"):
                    return h._send(400, {"error": "invalid_grant", "error_description": "redirect_uri mismatch"})
                v = form.get("code_verifier") or ""
                chal = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
                if chal != c["challenge"]:
                    return h._send(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})
                out = self._issue(cid, c["scopes"], provider)
                if provider == "slack":
                    out = {"ok": True, **out, "scope": ",".join(c["scopes"]), "team": {"id": "T1", "name": "Corp"}}
                return h._send(200, out)
            if form.get("grant_type") == "refresh_token":
                rt = form.get("refresh_token", "")
                info = self.refresh.get(rt)
                if self.fail_refresh or info is None or rt in self.revoked:
                    return h._send(400, {"error": "invalid_grant"})
                del self.refresh[rt]  # rotation: the old refresh token is dead
                out = self._issue(cid, info["scopes"], info["provider"])
                if provider == "slack":
                    out = {"ok": True, **out}
                return h._send(200, out)
            return h._send(400, {"error": "unsupported_grant_type"})

        # ---------- revoke
        if path.endswith("oauth2.googleapis.com/revoke"):
            tok = form.get("token", "")
            info = self.refresh.get(tok) or self.access.get(tok)
            self.revoked.add(tok)
            if info is not None:  # revoking a grant kills every token of that client
                self.revoked.update(t for t, i in self.access.items() if i["client_id"] == info["client_id"])
            return h._send(200, {})
        if path.endswith("api/auth.revoke"):
            if not self._bearer(h.headers):
                return h._send(200, {"ok": False, "error": "invalid_auth"})
            self.revoked.add((h.headers.get("Authorization") or "")[7:])
            return h._send(200, {"ok": True, "revoked": True})
        if re.search(r"applications/[^/]+/grant$", path) and method == "DELETE":
            self.revoked.add(str(form.get("access_token", "")))
            return h._send(204)

        # ---------- userinfo
        if path.endswith(("v1/userinfo", "v1.0/me", "api.github.com/user")):
            if not self._bearer(h.headers):
                return h._send(401, {"error": "invalid_token"})
            if "github" in path:
                return h._send(200, {"login": "alice-gh"})
            if "graph" in path:
                return h._send(200, {"mail": self.account, "userPrincipalName": self.account})
            return h._send(200, {"email": self.account, "sub": "123"})

        # ---------- Gmail
        g = "gmail.googleapis.com/gmail/v1/users/me/"
        if path == g + "messages/send":
            if not self._bearer(h.headers, "https://www.googleapis.com/auth/gmail.send"):
                return h._send(401, {"error": {"code": 401}})
            raw_msg = base64.urlsafe_b64decode(form.get("raw", "") + "==").decode("utf-8", "replace")
            self.gmail_sent.append({"raw": raw_msg})
            return h._send(200, {"id": f"sent{len(self.gmail_sent)}"})
        if path.startswith(g):
            if not self._bearer(h.headers, "https://www.googleapis.com/auth/gmail.readonly"):
                return h._send(401, {"error": {"code": 401}})
            sub = path[len(g):]
            if sub == "profile":
                return h._send(200, {"emailAddress": self.account, "historyId": str(self.gmail_history_id)})
            if sub == "history":
                start = int(q.get("startHistoryId", "0"))
                hist = [{"id": str(m["history_id"]), "messagesAdded": [{"message": {"id": m["id"]}}]}
                        for m in self.gmail_inbox if m["history_id"] > start]
                return h._send(200, {"history": hist, "historyId": str(self.gmail_history_id)})
            m = re.fullmatch(r"messages/([^/]+)(/attachments/([^/]+))?", sub)
            msg = next((x for x in self.gmail_inbox if m and x["id"] == m.group(1)), None)
            if msg is None:
                return h._send(404, {"error": {"code": 404}})
            if m.group(3):
                idx = int(m.group(3).replace("att", ""))
                data = base64.urlsafe_b64encode(msg["attachments"][idx][1]).decode()
                return h._send(200, {"data": data, "size": len(msg["attachments"][idx][1])})
            body_parts = [{"mimeType": "text/plain", "filename": "",
                           "body": {"data": base64.urlsafe_b64encode(msg["body"].encode()).decode()}}]
            for i, (fname, data) in enumerate(msg["attachments"]):
                body_parts.append({"mimeType": "application/octet-stream", "filename": fname,
                                   "body": {"attachmentId": f"att{i}", "size": len(data)}})
            return h._send(200, {"id": msg["id"], "threadId": "t1", "payload": {
                "headers": [{"name": "From", "value": msg["from"]}, {"name": "To", "value": self.account},
                            {"name": "Subject", "value": msg["subject"]}],
                "mimeType": "multipart/mixed", "parts": body_parts}})

        # ---------- Slack
        if path.endswith("api/chat.postMessage"):
            if not self._bearer(h.headers, "chat:write"):
                return h._send(200, {"ok": False, "error": "invalid_auth"})
            self.slack_posts.append(form)
            return h._send(200, {"ok": True, "channel": form.get("channel"), "ts": f"{len(self.slack_posts)}.0"})
        if path.endswith("api/chat.postEphemeral"):  # 5.2: refusal / result shown only to the clicking user
            if not self._bearer(h.headers, "chat:write"):
                return h._send(200, {"ok": False, "error": "invalid_auth"})
            self.slack_ephemeral.append(form)
            return h._send(200, {"ok": True})
        if path.endswith("api/chat.update"):  # 5.2: approval message replaced after a decision
            if not self._bearer(h.headers, "chat:write"):
                return h._send(200, {"ok": False, "error": "invalid_auth"})
            self.slack_updates.append(form)
            return h._send(200, {"ok": True, "channel": form.get("channel"), "ts": form.get("ts")})
        if path.endswith("api/openid.connect.userInfo"):  # 5.2: Sign in with Slack (identity linking)
            if not self._bearer(h.headers, "openid"):
                return h._send(200, {"ok": False, "error": "invalid_auth"})
            return h._send(200, {"ok": True, "sub": self.slack_user, "https://slack.com/user_id": self.slack_user,
                                 "https://slack.com/team_id": self.slack_team})
        if path.endswith("api/apps.connections.open"):  # 5.2: Socket Mode (app-level token)
            if (h.headers.get("Authorization") or "") != f"Bearer {self.app_level_token}":
                return h._send(200, {"ok": False, "error": "invalid_auth"})
            return h._send(200, {"ok": True, "url": self.socket_url})

        # ---------- Microsoft Graph (Part B)
        if path.endswith("v1.0/me/sendMail"):
            if not self._bearer(h.headers, "Mail.Send"):
                return h._send(401, {"error": {"code": "InvalidAuthenticationToken"}})
            self.graph_sent.append(form)
            return h._send(202)
        if "v1.0/me/mailFolders/inbox/messages/delta" in path:
            if not self._bearer(h.headers, "Mail.Read"):
                return h._send(401, {"error": {"code": "InvalidAuthenticationToken"}})
            since = int(q.get("since", "0") or 0)
            new = [x for x in self.graph_inbox if x["seq"] > since]
            top = max([since] + [x["seq"] for x in self.graph_inbox])
            delta = f"https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?since={top}"
            return h._send(200, {"value": [{"id": x["id"], "subject": x["subject"],
                                            "from": {"emailAddress": {"address": x["from"]}},
                                            "body": {"contentType": "text", "content": x["body"]},
                                            "hasAttachments": False} for x in new],
                                 "@odata.deltaLink": delta})

        # ---------- GitHub (Part B)
        gm = re.fullmatch(r"api\.github\.com/repos/([^/]+)/([^/]+)/issues(/(\d+)/comments)?", path)
        if gm and method == "POST":
            if not self._bearer(h.headers):
                return h._send(401, {"message": "Bad credentials"})
            self.github_issues.append({"repo": f"{gm.group(1)}/{gm.group(2)}", "issue": gm.group(4), **form})
            return h._send(201, {"number": len(self.github_issues), "html_url": "https://github.com/x"})

        # ---------- generic API (Part B: http_request with connection auth)
        if path.startswith("api.example-saas.com/"):
            if not self._bearer(h.headers):
                return h._send(401, {"error": "invalid_token"})
            return h._send(200, {"ok": True})

        return h._send(404, {"error": "not_found", "path": path})
