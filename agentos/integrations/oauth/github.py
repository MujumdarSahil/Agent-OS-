"""5.1 Part B (D8): GitHub issue / comment sink through an OAuth connection.

Admin configuration (``security.github_repos`` in agentos.config.yaml -> SecurityPolicy.github_repos):
    {"owner/repo": {"connection": "conn_...", "internal": false}}
- the flow's ``repo`` must be trusted (pinned or declassified) AND an exact allowlisted entry (canonical lower-case),
  never a value with look-alike characters; a near miss (edit distance <= 2 to an allowlisted repo) is named in the
  refusal ("looks like ...");
- the connection is chosen by the admin per repo (owner decision D6: the flow never names it, so a model or an email
  cannot pick a connection);
- untrusted title / body only to a repo the admin marked internal (private); creating issues is EXTERNAL_SEND, so the
  existing approval rules for external sinks apply.
"""

from __future__ import annotations

import re
from typing import Any

from agentos.engine.flows.rules import SinkArgumentRejected
from agentos.integrations.oauth.http import OAuthHTTPError, oauth_error_code
from agentos.integrations.oauth.service import OAuthError

REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
API = "https://api.github.com/repos"
MAX_TITLE = 256
MAX_BODY = 60_000


def canonical_repo(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.strip()
    return v.lower() if REPO_RE.fullmatch(v) else None


def _distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _fold(value: str) -> str:
    """NFKC + the 4.1b confusables map (Cyrillic / Greek look-alikes -> Latin), lower case."""
    import unicodedata

    from agentos.engine.flows.destinations import CONFUSABLES

    return "".join(CONFUSABLES.get(c, c) for c in unicodedata.normalize("NFKC", value)).strip().lower()


def lookalike_of(value: Any, allowed: list[str]) -> str | None:
    """The allowlisted repo that ``value`` most closely imitates (after folding look-alike characters, edit distance
    <= 2), else None."""
    if not isinstance(value, str):
        return None
    raw, folded = value.strip().lower(), _fold(value)
    best: tuple[int, str] | None = None
    for a in allowed:
        if raw == a:
            continue
        d = _distance(folded, a)
        if d <= 2 and (best is None or d < best[0]):
            best = (d, a)
    return best[1] if best else None


def validate_github_args(args: dict[str, Any], repos: dict[str, dict[str, Any]]) -> tuple[str, str, str, int | None]:
    extra = sorted(k for k in args if k not in ("repo", "title", "body", "issue_number"))
    if extra:
        raise SinkArgumentRejected(f"github_issue: unknown argument(s) {', '.join(map(str, extra))[:100]}")
    repo = canonical_repo(args.get("repo"))
    if repo is None:
        raise SinkArgumentRejected("github_issue: 'repo' must be owner/repo")
    allowed = sorted(repos)
    if repo not in repos:
        near = lookalike_of(args.get("repo"), allowed)
        raise SinkArgumentRejected(f"github_issue: repository {repo!r} is not on the admin allowlist"
                                   + (f" (it looks like {near!r})" if near else ""))
    from agentos.engine.flows.destinations import is_confusable

    if is_confusable(args.get("repo"), "channel"):
        raise SinkArgumentRejected("github_issue: the repository name contains look-alike characters")
    from agentos.integrations.notify.channels import _as_text

    title = args.get("title")
    body = _as_text(args.get("body"))  # a mapped object is sent as JSON text (same as send_email / send_slack)
    num = args.get("issue_number")
    if num is not None and (not isinstance(num, int) or isinstance(num, bool) or num < 1):
        raise SinkArgumentRejected("github_issue: 'issue_number' must be a positive integer")
    if num is None and (not isinstance(title, str) or not title.strip()):
        raise SinkArgumentRejected("github_issue: a new issue needs a 'title'")
    if isinstance(title, str) and len(title) > MAX_TITLE:
        raise SinkArgumentRejected(f"github_issue: 'title' is longer than {MAX_TITLE} characters")
    if not isinstance(body, str) or len(body) > MAX_BODY:
        raise SinkArgumentRejected(f"github_issue: 'body' must be text up to {MAX_BODY} characters")
    return repo, str(title or ""), body, num


class GitHubIssueTransport:
    """github_issue sink: validates BEFORE the intent; a pending intent is never resent (retry_safe = False)."""

    retry_safe = False

    def __init__(self, oauth: Any, policy: Any) -> None:
        self.oauth = oauth
        self.policy = policy

    def _repos(self) -> dict[str, dict[str, Any]]:
        return {k.lower(): v for k, v in (getattr(self.policy, "github_repos", None) or {}).items()}

    async def avalidate(self, args: dict[str, Any]) -> None:
        validate_github_args(args, self._repos())

    async def asend(self, idempotency_key: str, **args: Any) -> dict[str, Any]:
        repos = self._repos()
        repo, title, body, num = validate_github_args(args, repos)
        conn_id = str((repos.get(repo) or {}).get("connection") or "")
        if not conn_id:
            raise SinkArgumentRejected(f"github_issue: no connection is configured for {repo!r}")
        marker = f"\n\n<!-- agentos:{idempotency_key} -->"
        if num is None:
            url, payload = f"{API}/{repo}/issues", {"title": title, "body": body + marker}
        else:
            url, payload = f"{API}/{repo}/issues/{num}/comments", {"body": body + marker}
        from agentos.integrations.notify.senders import DeliveryError

        try:
            resp = await self.oauth.api(conn_id, "api", "POST", url, json_body=payload,
                                        headers={"Accept": "application/vnd.github+json"})
        except (OAuthHTTPError, OAuthError) as e:
            raise DeliveryError(f"GitHub via connection failed: {e}") from None
        if resp.status not in (200, 201):
            code = oauth_error_code(resp)
            raise DeliveryError(f"GitHub answered HTTP {resp.status}{', ' + code if code else ''}")
        number = (resp.json() or {}).get("number")
        return {"status": "sent", "repo": repo, "number": number, "idempotency_key": idempotency_key}
