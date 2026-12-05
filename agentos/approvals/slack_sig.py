"""5.2 D8: Slack request signing (v0). https://api.slack.com/authentication/verifying-requests-from-slack

signature = "v0=" + hex(HMAC-SHA256(signing_secret, "v0:" + timestamp + ":" + raw_body)), compared in constant time.
The timestamp must be within MAX_AGE_S of the server clock (both directions). The replay key returned on success
is sha256(timestamp | signature); the caller stores it with ``insert_if_absent`` (shared by workers).
Nothing here logs or returns the secret or the signature.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Mapping

MAX_AGE_S = 300
MAX_BODY_BYTES = 64 * 1024


class SlackAuthError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # missing_headers | bad_timestamp | stale_timestamp | bad_signature


def sign(secret: str, timestamp: str, body: bytes) -> str:
    base = b"v0:" + timestamp.encode("ascii") + b":" + body
    return "v0=" + hmac.new(secret.encode("utf-8"), base, hashlib.sha256).hexdigest()


def verify(secret: str, headers: Mapping[str, str], body: bytes, now: float) -> str:
    """Raises SlackAuthError; returns the replay key on success. ``headers`` keys are lower case."""
    ts = headers.get("x-slack-request-timestamp") or ""
    sig = headers.get("x-slack-signature") or ""
    if not ts or not sig:
        raise SlackAuthError("missing_headers")
    if not ts.isdigit() or len(ts) > 12:
        raise SlackAuthError("bad_timestamp")
    if abs(now - int(ts)) > MAX_AGE_S:
        raise SlackAuthError("stale_timestamp")
    if not sig.startswith("v0=") or len(sig) != 67:
        raise SlackAuthError("bad_signature")
    if not secret or not hmac.compare_digest(sign(secret, ts, body).encode("ascii"), sig.encode("ascii", "replace")):
        raise SlackAuthError("bad_signature")
    return hashlib.sha256(f"{ts}|{sig}".encode("ascii")).hexdigest()
