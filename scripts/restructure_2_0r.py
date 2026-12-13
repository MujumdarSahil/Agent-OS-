#!/usr/bin/env python
"""2.0-R restructure tool: ``git mv`` + mechanical reference rewrite, one area per run (docs/evidence/2.0-R.md).

    python scripts/restructure_2_0r.py --area <name> [--dry-run]
    python scripts/restructure_2_0r.py --check      # list remaining references to old paths

Behaviour-preserving moves only. Per area it:
  1. moves files/directories with ``git mv`` (history follows them);
  2. rewrites dotted module names (imports, ``patch("...")`` targets, logger names) and slash paths in tracked
     text files, longest old prefix first; ``from <pkg> import <module>`` where the module changed package;
  3. shifts ``Path(__file__).parents[N]`` / ``.parent`` chains / nested ``os.path.dirname`` in moved files so they
     still point at the same directory outside the moved unit;
  4. regenerates the alias table in ``agentos/_compat.py`` (old public path -> new path).
Historical records (docs/evidence, CHANGELOGs, benchmark results) are never rewritten.
"""
from __future__ import annotations

import argparse
import glob
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]

_CORE_LEGACY = ["agent", "squad", "planner", "router", "umb_adapter", "federation", "base", "bootstrap",
                "composite_agent", "cybersecurity_agents", "security_agents", "self_verification", "cag",
                "rag_manager", "chunkers", "hybrid_search", "retrieval_adapters", "retrieval_training"]
_PKG_LEGACY = ["agents", "cybercore", "modelhub", "missions", "dmsg", "comms", "mcp_connectors", "tools",
               "prompt_templates", "examples", "config"]
_CORE_DIRS = {"retrieval_adapters"}


def _core(names, dest):
    return [(f"agentos/core/{n}" if n in _CORE_DIRS else f"agentos/core/{n}.py",
             f"{dest}/{n}" if n in _CORE_DIRS else f"{dest}/{n}.py") for n in names]


# area -> ordered (old path, new path). Directories move whole.
AREAS: dict[str, list[tuple[str, str]]] = {
    "tests": [
        ("agentos/tests/audit_5_7a", "tests/security/audit_5_7a"),
        ("agentos/tests", "tests/unit/agentos"),
        ("agentos/packaging/tests", "tests/unit/packaging"),
        ("agentos_server/tests", "tests/integration/server"),
        ("tests/ci/test_awib*.py", "tests/security/awib/"),
        ("tests/ci/test_mock_no_egress.py", "tests/security/awib/test_mock_no_egress.py"),
        ("tests/ci", "tests/e2e"),
    ],
    "legacy": (
        _core(_CORE_LEGACY, "agentos/legacy")
        + [(f"agentos/{p}", f"agentos/legacy/{p}") for p in _PKG_LEGACY]
        + [("agentos/demo.py", "agentos/legacy/demo.py"),
           ("agentos/demo_cybersecurity.py", "agentos/legacy/demo_cybersecurity.py"),
           ("agentos/mcp/security", "agentos/legacy/mcp_security"),
           ("agentos/mcp/plugin_loader.py", "agentos/legacy/mcp_plugin_loader.py")]
    ),
    "engine": [("agentos/flows", "agentos/engine/flows"), ("agentos/queue", "agentos/engine/queue"),
               ("agentos/triggers", "agentos/engine/triggers")],
    "security": (
        [(f"agentos/{p}", f"agentos/security/{p}") for p in ["pii", "access", "sandbox", "workspaces", "redteam"]]
        + [("agentos/proxy_trust.py", "agentos/security/proxy_trust.py")]
        + _core(["home_guard", "offline_check", "offline_bootstrap"], "agentos/security")
    ),
    "storage": (
        [(f"agentos/{p}", f"agentos/storage/{p}") for p in ["migrations", "backup"]]
        + [("agentos/company_rules_store.py", "agentos/storage/company_rules_store.py")]
        + _core(["checkpoint", "config_models", "project_ops", "locations", "system_settings"], "agentos/storage")
    ),
    "integrations": [(f"agentos/{p}", f"agentos/integrations/{p}")
                     for p in ["llm", "mcp", "oauth", "notify", "approvals", "knowledge"]],
    "governance": (
        [("agentos/core/governance.py", "agentos/governance/governance_engine.py"),
         ("agentos/core/admin_config.py", "agentos/governance/admin_config.py"),
         ("agentos/telemetry.py", "agentos/governance/telemetry.py")]
        + [(f"agentos/{p}", f"agentos/governance/{p}") for p in ["audit", "usage", "review", "compliance"]]
    ),
    "builder": [("agentos/flowtests", "agentos/builder/flowtests"),
                ("agentos/onboarding.py", "agentos/builder/onboarding.py")],
    "packs": [("agentos/packaging", "agentos/packs/packaging"), ("agentos/templates", "agentos/packs/templates")],
    "cli": [("agentos/app.py", "agentos/cli/app.py")]
           + _core(["logging_config", "dotenv_loader", "server_mode", "worker_env"], "agentos/cli"),
    "apps": [("SWE/agentos_swe", "apps/swe/agentos_swe"), ("SWE/docs", "apps/swe/docs"),
             ("README_SWE.md", "apps/swe/README.md"), ("SWE/README_SWE.md", "apps/swe/docs/README_package.md"),
             ("CHANGELOG_SWE.md", "apps/swe/CHANGELOG.md"), ("SWE/tests/swe", "tests/apps/swe"),
             ("SWE/tests/conftest.py", "tests/apps/conftest.py")],
    "deploy": [("docker", "deploy/docker"), ("security/audit-exemptions.json", "deploy/security/audit-exemptions.json")],
    "docs": [("demo", "examples/demo"), ("agentos/docs", "docs/v1/agentos-docs")],
}
AREA_ORDER = list(AREAS)

# New package markers created by an area (path -> docstring).
NEW_PACKAGES = {
    "tests": {"tests/__init__.py": "AgentOS test suites (2.0-R layout: unit, integration, security, e2e, live, apps).",
              "tests/unit/__init__.py": "Unit tests.",
              "tests/integration/__init__.py": "Integration tests (in-process FastAPI app).",
              "tests/security/__init__.py": "Security tests (audit findings, AWIB, no-egress)."},
    "legacy": {"agentos/legacy/__init__.py": "AgentOS v1 code (Agent, Squad, Planner, ...). Kept working; new "
               "features do not go here. Old import paths resolve via agentos._compat."},
    "engine": {"agentos/engine/__init__.py": "Flow engine: flows, queue and triggers."},
    "integrations": {"agentos/integrations/__init__.py": "Integrations: LLM, MCP, OAuth, notify, approvals, knowledge."},
    "governance": {"agentos/governance/__init__.py": "Governance: GovernanceEngine, admin config, audit, usage, "
                   "review, compliance, telemetry."},
}
# Files copied (not moved) by an area: identical content, listed in the report.
COPIES = {"tests": [("tests/unit/agentos/conftest.py", "tests/security/conftest.py")]}

# Paths whose Python names are relative to a sys.path entry or that are not Python (no dotted rename).
_NO_DOTTED = ("tests/ci", "tests/e2e", "tests/security/awib", "SWE/", "apps/", "tests/apps", "docker", "deploy",
              "security/", "demo", "examples", "docs", "README", "CHANGELOG", "agentos/docs")
# Exact string literals that look like module paths but are identifiers (entry-point groups, docker label).
PROTECTED_LITERALS = {"agentos.tools", "agentos.agents", "agentos.sandbox"}
# Dotted keys not rewritten as text (collide with file names such as agentos.config.yaml); aliased only.
TEXT_SKIP_KEYS = {"agentos.config"}
EXTRA_DOTTED = {"legacy": {"agentos.config.default_config": "agentos.legacy.config.default_config"}}

TEXT_EXT = {".py", ".md", ".yml", ".yaml", ".toml", ".txt", ".cfg", ".ini", ".sh", ".ps1", ".ts", ".tsx", ".js",
            ".json", ".html", ".tpl"}
TEXT_NAMES = {"Dockerfile", ".dockerignore", ".gitignore", ".gitleaks.toml", ".gitattributes"}
EXCLUDE = re.compile(r"^(docs/evidence/|benchmarks/results/|CHANGELOG\.md$|docs/CHANGELOG\.md$|docs/status/|CHANGELOG_SWE\.md$|apps/swe/CHANGELOG\.md$|"
                     r"agentos/_compat\.py$|scripts/restructure_2_0r\.py$|tests/unit/test_compat_shims_2_0r\.py$|"
                     r"ui/package-lock\.json$|paper/artifact/results)")
_TEST_PREFIXES = ("agentos.tests", "agentos_server.tests", "agentos.packaging.tests")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def expand(area: str) -> list[tuple[str, str]]:
    out = []
    for old, new in AREAS[area]:
        if "*" in old:
            for m in sorted(glob.glob(str(ROOT / old))):
                rel = Path(m).relative_to(ROOT).as_posix()
                out.append((rel, new + PurePosixPath(rel).name))
        else:
            out.append((old, new))
    return out


def dotted(path: str) -> str | None:
    if path.startswith(_NO_DOTTED) or not (path.startswith("agentos") or path.startswith("tests/")):
        return None
    p = path[:-3] if path.endswith(".py") else path
    return p.replace("/", ".")


def dotted_map(areas: list[str]) -> dict[str, str]:
    m: dict[str, str] = {}
    for a in areas:
        for old, new in AREAS[a]:
            if "*" in old:
                continue
            o, n = dotted(old), dotted(new)
            if o and n and o != n:
                m[o] = n
        m.update(EXTRA_DOTTED.get(a, {}))
    return m


def alias_map(areas: list[str]) -> dict[str, str]:
    """Old public dotted path -> new path (test packages are not public, so not aliased)."""
    return {o: n for o, n in dotted_map(areas).items() if not o.startswith(_TEST_PREFIXES)}


# ----------------------------------------------------------------------------------------------- rewriting
def _dotted_regex(keys):
    alts = "|".join(re.escape(k) for k in sorted(keys, key=len, reverse=True))
    return re.compile(r"(?<![\w.])(" + alts + r")(?![\w])")


def _path_regex(keys):
    # A one-segment key with no extension (docker, demo) is also a common word and identifier: match it only
    # as a path prefix ("docker/..."), never alone. Joined paths such as ROOT / "docker" are fixed by hand.
    multi = [k for k in keys if "/" in k or "." in k]
    single = [k for k in keys if k not in multi]
    alts = [re.escape(k) + r"(?![\w\-])(?!\.\w)" for k in sorted(multi, key=len, reverse=True)]
    alts += [re.escape(k) + r"(?=/)" for k in sorted(single, key=len, reverse=True)]
    return re.compile(r"(?<![\w.\-])(?<!\w/)(" + "|".join(alts) + r")")


_FROM = re.compile(r"^([ \t]*)from ([\w.]+) import ([\w ,]+?)([ \t]*(?:#[^\r\n]*)?)(?=\r?$)", re.M)


def _from_sub(dmap):
    def sub(m):
        pkg = m.group(2)
        parts = []
        for n in (x.strip() for x in m.group(3).split(",")):
            base, _, alias = n.partition(" as ")
            full = f"{pkg}.{base.strip()}"
            parts.append((dmap[full], alias.strip() or base.strip()) if full in dmap else None)
        if not any(parts):
            return m.group(0)
        if not all(parts):
            print(f"  WARN mixed from-import left as is: {m.group(0).strip()}")
            return m.group(0)
        parents = {p[0].rpartition(".")[0] for p in parts}
        if len(parents) != 1:
            print(f"  WARN from-import split across packages left as is: {m.group(0).strip()}")
            return m.group(0)
        items = []
        for new, local in parts:
            leaf = new.rpartition(".")[2]
            items.append(leaf if leaf == local else f"{leaf} as {local}")
        return f"{m.group(1)}from {parents.pop()} import {', '.join(items)}{m.group(4)}"
    return sub


def rewrite_text(text: str, dmap: dict[str, str], pmap: dict[str, str], is_py: bool) -> str:
    if is_py and dmap:
        text = _FROM.sub(_from_sub(dmap), text)
    keys = {k: v for k, v in dmap.items() if k not in TEXT_SKIP_KEYS}
    if keys:
        rx = _dotted_regex(keys)

        def dsub(m):
            s, e = m.start(1), m.end(1)
            if (m.group(1) in PROTECTED_LITERALS and 0 < s and e < len(text)
                    and text[s - 1] in "\"'" and text[e] == text[s - 1]):
                return m.group(1)
            return keys[m.group(1)]
        text = rx.sub(dsub, text)
    if pmap:
        text = _path_regex(pmap).sub(lambda m: pmap[m.group(1)], text)
    return text


_PARENTS = re.compile(r"((?:pathlib\.)?Path\(__file__\)(?:\.resolve\(\)|\.absolute\(\))?)\.parents\[(\d+)\]")
_PARENT_CHAIN = re.compile(r"((?:pathlib\.)?Path\(__file__\)(?:\.resolve\(\)|\.absolute\(\))?)((?:\.parent)+)(?![\w\[])")
_DIRNAME = re.compile(r"((?:os\.path\.dirname\(\s*)+)((?:os\.path\.(?:abspath|realpath)\()?__file__\)?)")


def _new_level(old_file: PurePosixPath, new_file: PurePosixPath, unit_old: PurePosixPath, level: int):
    """``level`` indexes ``.parents``. Returns the new index, or None when it cannot be expressed."""
    ancestors = list(old_file.parents)
    if level >= len(ancestors) - 1:
        # at or beyond the repo root ("."): keep pointing at the same absolute place
        extra = level - (len(ancestors) - 1)
        return len(new_file.parents) - 1 + extra
    target = ancestors[level]
    if target == unit_old or unit_old in target.parents:
        return level  # inside the moved unit: moved with it
    new_anc = list(new_file.parents)
    return new_anc.index(target) if target in new_anc else None


def rewrite_depth(text, old_file, new_file, unit_old, log):
    def p_sub(m):
        lvl = int(m.group(2))
        nl = _new_level(old_file, new_file, unit_old, lvl)
        if nl is None:
            log(f"  WARN {new_file}: parents[{lvl}] target not an ancestor; left")
            return m.group(0)
        return f"{m.group(1)}.parents[{nl}]"

    def c_sub(m):
        k = m.group(2).count(".parent")
        nl = _new_level(old_file, new_file, unit_old, k - 1)
        if nl is None:
            log(f"  WARN {new_file}: .parent x{k} target not an ancestor; left")
            return m.group(0)
        return m.group(1) + ".parent" * (nl + 1)

    text = _PARENTS.sub(p_sub, text)
    text = _PARENT_CHAIN.sub(c_sub, text)
    # k nested os.path.dirname( around [abspath(]__file__[)], followed by k closing parens
    out, pos = [], 0
    for m in _DIRNAME.finditer(text):
        k = m.group(1).count("os.path.dirname(")
        tail = text[m.end():]
        closing = re.match(r"(?:\s*\)){%d}" % k, tail)
        nl = _new_level(old_file, new_file, unit_old, k - 1)
        if not closing or nl is None:
            if nl is None:
                log(f"  WARN {new_file}: dirname x{k} target not an ancestor; left")
            continue
        if nl == k - 1:
            continue
        out.append(text[pos:m.start()])
        out.append("os.path.dirname(" * (nl + 1) + m.group(2) + ")" * (nl + 1))
        pos = m.end() + closing.end()
    out.append(text[pos:])
    return "".join(out)


def tracked_text_files() -> list[str]:
    files = []
    for f in git("ls-files").splitlines():
        if EXCLUDE.match(f):
            continue
        p = PurePosixPath(f)
        if (p.suffix in TEXT_EXT or p.name in TEXT_NAMES) and (ROOT / f).is_file():
            files.append(f)
    return files


# ----------------------------------------------------------------------------------------------- compat table
def write_compat(areas: list[str]) -> None:
    path = ROOT / "agentos/_compat.py"
    src = path.read_text(encoding="utf-8")
    body = "".join(f"    {o!r}: {n!r},\n" for o, n in sorted(alias_map(areas).items()))
    new = re.sub(r"(# BEGIN 2\.0-R ALIASES\n)(.*?)([ \t]*# END 2\.0-R ALIASES)",
                 lambda m: m.group(1) + body + m.group(3), src, flags=re.S)
    path.write_bytes(new.encode("utf-8"))


def applied_areas() -> list[str]:
    done = []
    for a in AREA_ORDER:
        old, new = next((o, n) for o, n in AREAS[a] if "*" not in o)
        if (ROOT / new).exists() and not (ROOT / old).exists():
            done.append(a)
    return done


def run_area(area: str, dry: bool) -> None:
    moves = expand(area)
    print(f"== area {area}: {len(moves)} moves")
    for old, new in moves:
        if not (ROOT / old).exists():
            sys.exit(f"missing source {old} (area already applied?)")
        print(f"  git mv {old} -> {new}")
    if dry:
        return
    moved: dict[str, tuple[str, str]] = {}  # new file -> (old file, old unit root)
    for old, new in moves:
        old_files = git("ls-files", old).splitlines()
        (ROOT / new).parent.mkdir(parents=True, exist_ok=True)
        git("mv", old, new)
        for f in old_files:
            moved[new + f[len(old):] if f != old else new] = (f, old)
    for p, doc in NEW_PACKAGES.get(area, {}).items():
        if not (ROOT / p).exists():
            (ROOT / p).parent.mkdir(parents=True, exist_ok=True)
            (ROOT / p).write_bytes(f'"""{doc}"""\n'.encode("utf-8"))
            git("add", p)
            print(f"  new {p}")
    for src, dst in COPIES.get(area, []):
        (ROOT / dst).write_bytes((ROOT / src).read_bytes())
        git("add", dst)
        print(f"  copy {src} -> {dst}")
    dmap = dotted_map([area])
    pmap = {o: n for o, n in moves}
    changed = 0
    for f in tracked_text_files():
        fp = ROOT / f
        raw = fp.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        new = rewrite_text(text, dmap, pmap, f.endswith(".py"))
        if f in moved and f.endswith(".py"):
            old_f, unit = moved[f]
            unit_p = PurePosixPath(old_f) if unit.endswith(".py") else PurePosixPath(unit)
            new = rewrite_depth(new, PurePosixPath(old_f), PurePosixPath(f), unit_p, print)
        if new != text:
            fp.write_bytes(new.encode("utf-8"))
            changed += 1
    if (ROOT / "agentos/_compat.py").exists():
        write_compat(applied_areas())
    print(f"  rewrote {changed} files; dotted keys {len(dmap)}; path keys {len(pmap)}")


def rewrite_from_all() -> None:
    """Re-run only the ``from <pkg> import <module>`` rule for every applied area (CRLF fix, 2.0-R)."""
    dmap = dotted_map(applied_areas())
    changed = 0
    for f in tracked_text_files():
        if not f.endswith(".py") or f == "agentos/core/__init__.py":
            continue
        fp = ROOT / f
        text = fp.read_bytes().decode("utf-8", errors="strict")
        new = _FROM.sub(_from_sub(dmap), text)
        if new != text:
            fp.write_bytes(new.encode("utf-8"))
            changed += 1
            print(f"  from-import rewritten: {f}")
    print(f"  {changed} files")


def check() -> int:
    done = applied_areas()
    dmap = {k: v for k, v in dotted_map(done).items() if k not in TEXT_SKIP_KEYS}
    pmap: dict[str, str] = {}
    for a in done:
        pmap.update(dict(expand(a)))
    rxs = [r for r in ((_dotted_regex(dmap) if dmap else None), (_path_regex(pmap) if pmap else None)) if r]
    hits = 0
    full = dotted_map(done)
    for f in tracked_text_files():
        if f.endswith(".py") and f != "agentos/core/__init__.py":
            for m in _FROM.finditer((ROOT / f).read_text(encoding="utf-8", errors="replace")):
                if any(f"{m.group(2)}.{n.split(' as ')[0].strip()}" in full for n in m.group(3).split(",")):
                    print(f"{f}: {m.group(0).strip()}")
                    hits += 1
    for f in tracked_text_files():
        if f == "agentos/core/__init__.py":
            continue
        for i, line in enumerate((ROOT / f).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for rx in rxs:
                m = rx.search(line)
                if m and not (m.group(1) in PROTECTED_LITERALS and line[m.start(1) - 1:m.start(1)] in "\"'"):
                    print(f"{f}:{i}: {line.strip()[:150]}")
                    hits += 1
                    break
    print(f"applied areas: {done}; remaining old references: {hits}")
    return 1 if hits else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--area", choices=AREA_ORDER)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--print-aliases", action="store_true")
    ap.add_argument("--rewrite-from", action="store_true")
    a = ap.parse_args()
    if a.rewrite_from:
        rewrite_from_all()
        return 0
    if a.print_aliases:
        for o, n in sorted(alias_map(AREA_ORDER).items()):
            print(o, "->", n)
        return 0
    if a.check:
        return check()
    if not a.area:
        ap.error("--area or --check")
    run_area(a.area, a.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
