"""Install hints must name the PyPI distribution ``agentos-secure``, never ``agentos``.

MOCK: static text scan of git-tracked files, nothing imported or installed. ``agentos`` on PyPI belongs to an
unrelated project (INSTALL.md, Option B), so a hint naming it would install someone else's code. ``docs/`` is not
scanned: some pages name the wrong package on purpose, to warn about it.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCANNED = ["agentos", "agentos_server", "examples"]

# The extras form (agentos[sso]), or an install command whose package argument is plain "agentos".
# A longer name (agentos-secure, agentos_server, my_agentos) and a path (./agentos, agentos/x) do not match.
WRONG_HINT = re.compile(
    r"""(?<![\w./-])agentos\[[a-z][\w,\s-]*\]
      | \b(?:pip[\d.]*|pipx|uv|poetry)\s+(?:install|add)\s+(?:-{1,2}[\w-]+\s+)*["'`]?agentos(?![\w/\[-]|\.\w)""",
    re.VERBOSE | re.IGNORECASE,
)


def _tracked_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", *SCANNED], cwd=ROOT, capture_output=True, check=True
    ).stdout.decode("utf-8")
    return [ROOT / name for name in out.split("\0") if name]


def _wrong_hints(text: str) -> list[tuple[int, str]]:
    return [(text.count("\n", 0, m.start()) + 1, m.group(0)) for m in WRONG_HINT.finditer(text)]


def test_no_tracked_source_suggests_installing_the_wrong_package():
    files = _tracked_files()
    for top in SCANNED:
        assert any(f.relative_to(ROOT).parts[0] == top for f in files), f"no tracked files found under {top}/"
    offenders = []
    for f in files:
        if not f.is_file():  # deleted in the working tree but still in the index
            continue
        data = f.read_bytes()
        if b"\0" in data:  # binary
            continue
        rel = f.relative_to(ROOT).as_posix()
        offenders += [f"{rel}:{line}: {hit}" for line, hit in _wrong_hints(data.decode("utf-8", errors="replace"))]
    assert not offenders, "install hints must say agentos-secure, not agentos:\n" + "\n".join(offenders)


@pytest.mark.parametrize("text", [
    "pip install 'agentos[sso]'",
    'pip install "agentos[pii-ner]"',
    "Install agentos[otel] to enable telemetry",
    "extra: agentos[platform,sso]",
    "pip install agentos",
    "pip install -U agentos.",
    "python -m pip install --pre agentos==2.0.0",
    "uv add agentos",
])
def test_pattern_catches_wrong_hints(text):
    assert _wrong_hints(text)


@pytest.mark.parametrize("text", [
    "pip install 'agentos-secure[sso]'",
    "pip install --pre agentos-secure",
    'pip install -e ".[otel]"',
    "pip install ./agentos",
    "agentos sandbox install-wasm",
    "import agentos",
])
def test_pattern_accepts_correct_text(text):
    assert not _wrong_hints(text)
