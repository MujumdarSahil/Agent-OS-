"""2.0-R: code in this repository imports only the new module paths (old paths are for outside users only).

MOCK: static AST scan, nothing imported or executed. An old path is anything agentos._compat.resolve() maps,
plus the deprecated agentos.core re-export package itself.
"""
from __future__ import annotations

import ast
from pathlib import Path

from agentos import _compat

ROOT = Path(__file__).resolve().parents[2]
SCANNED = ["agentos", "agentos_server", "apps", "tests", "scripts", "examples", "benchmarks", "main.py"]
EXEMPT = {
    "agentos/_compat.py",                       # the alias table itself
    "agentos/core/__init__.py",                 # the agentos.core re-export shim
    "tests/unit/test_compat_shims_2_0r.py",     # imports old paths on purpose
}


def _is_old(name: str) -> bool:
    return name == "agentos.core" or _compat.resolve(name) is not None


def _old_imports(path: Path) -> list[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError:
        return []
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names if _is_old(a.name)]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if _is_old(node.module):
                found.append(node.module)
            found += [f"{node.module}.{a.name}" for a in node.names if _is_old(f"{node.module}.{a.name}")]
    return found


def test_no_internal_code_imports_an_old_path():
    offenders = []
    for top in SCANNED:
        base = ROOT / top
        files = [base] if base.is_file() else base.rglob("*.py")
        for f in files:
            rel = f.relative_to(ROOT).as_posix()
            if rel in EXEMPT or "node_modules" in rel or "/static/" in rel:
                continue
            offenders += [f"{rel}: {name}" for name in _old_imports(f)]
    assert not offenders, "old import paths in repo code:\n" + "\n".join(offenders)
