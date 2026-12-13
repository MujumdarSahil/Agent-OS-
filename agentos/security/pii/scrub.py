"""6.2 (D9): keep detected PII out of logs, span attributes, audit details and error messages.

``scrub_text`` replaces every detected span with ``[pii:<type>]``; ``scrub_value`` does the same inside JSON-like
values. ``PiiLogFilter`` applies it to every log record of the ``agentos`` / ``agentos_server`` loggers: the
message and args are formatted first, so PII in arguments is caught too. ``install_log_filter`` is idempotent.
"""

from __future__ import annotations

import logging
from typing import Any

from agentos.security.pii.policy import PiiPolicy, default_policy


def scrub_text(text: str, policy: PiiPolicy | None = None) -> str:
    if not isinstance(text, str) or not text:
        return text
    pol = policy or default_policy()
    found = pol.detect(text)
    if not found:
        return text
    out = text
    for f in reversed(found):
        out = out[:f.start] + f"[pii:{f.type}]" + out[f.end:]
    return out


def scrub_value(value: Any, policy: PiiPolicy | None = None, _depth: int = 0) -> Any:
    if _depth > 32:
        return value
    if isinstance(value, str):
        return scrub_text(value, policy)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int) and abs(value) >= 10**8:
        s = str(value)
        return scrub_text(s, policy) if (policy or default_policy()).detect(s) else value
    if isinstance(value, dict):
        return {k: scrub_value(v, policy, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_value(v, policy, _depth + 1) for v in value]
    return value


class PiiLogFilter(logging.Filter):
    """Scrubs the formatted message (and exception text) of every record that passes through."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # a broken format string: leave the record to the handler's own error path
            return True
        clean = scrub_text(msg)
        if clean != msg:
            record.msg, record.args = clean, None
        if record.exc_info and record.exc_info[1] is not None:
            text = logging.Formatter().formatException(record.exc_info)
            clean_exc = scrub_text(text)
            if clean_exc != text:
                record.exc_text, record.exc_info = clean_exc, None
        return True


_FILTER = PiiLogFilter()
_installed = False


def install_log_filter() -> None:
    """Scrub every log record when it is created, whatever logger or handler it goes to (idempotent).

    A logger-level filter would only see records logged on that exact logger (not its children), and a handler
    filter misses handlers added later (uvicorn, pytest). The record factory sees every record. The exception
    text is scrubbed into ``exc_text``, which formatters use as is, so ``exc_info`` stays for handlers that need it.
    """
    global _installed
    if _installed:
        return
    previous = logging.getLogRecordFactory()

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = previous(*args, **kwargs)
        try:
            msg = record.getMessage()
            clean = scrub_text(msg)
            if clean != msg:
                # keep the record's shape where possible: formatters such as uvicorn's access log unpack
                # ``record.args``, so each string argument is scrubbed in place. If the formatted message still
                # holds PII (PII in the template, in a non-string argument, or spanning two of them), the message is
                # collapsed into one scrubbed string instead
                kept = False
                if isinstance(record.args, tuple) and record.args:
                    record.args = tuple(scrub_text(a) if isinstance(a, str) else a for a in record.args)
                    formatted = record.getMessage()
                    kept = scrub_text(formatted) == formatted
                if not kept:
                    record.msg, record.args = clean, None
            if record.exc_info and record.exc_info[1] is not None:
                record.exc_text = scrub_text(logging.Formatter().formatException(record.exc_info))
        except Exception:  # fail closed: a record that cannot be checked is withheld, logging itself keeps working
            record.msg, record.args, record.exc_info, record.exc_text = "[log message withheld: PII check failed]", \
                None, None, None
        return record

    logging.setLogRecordFactory(factory)
    _installed = True
