#!/usr/bin/env python3
"""Verify single-source versioning across agentos/__version__.py, pyproject.toml, ui/package.json, and optional git tag."""

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_agentos_version(root: Path = ROOT) -> str:
    """Parse __version__ from agentos/__version__.py without importing agentos."""
    version_file = root / "agentos" / "__version__.py"
    text = version_file.read_text(encoding="utf-8")
    m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE)
    if not m:
        raise ValueError(f"Could not find __version__ in {version_file}")
    return m.group(1).strip()


def pep440_to_npm_semver(ver: str) -> str:
    """Convert PEP 440 pre-release versions (e.g. 2.0.0a1) to npm semver (2.0.0-a1)."""
    m = re.fullmatch(r"(\d+\.\d+\.\d+)((?:a|b|rc)\d+)?", ver)
    if not m:
        return ver
    base, pre = m.group(1), m.group(2)
    return f"{base}-{pre}" if pre else base


def verify_version(tag: str | None = None, root: Path = ROOT) -> str:
    """Check version consistency and optional git tag match. Returns __version__."""
    version = read_agentos_version(root)

    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    dyn = pyproject.get("project", {}).get("dynamic", [])
    if "version" not in dyn:
        raise ValueError("pyproject.toml [project].dynamic must include 'version'")
    dyn_attr = pyproject.get("tool", {}).get("setuptools", {}).get("dynamic", {}).get("version", {}).get("attr")
    if dyn_attr != "agentos.__version__.__version__":
        raise ValueError(f"pyproject.toml dynamic version attr mismatch: {dyn_attr!r}")

    ui_pkg = json.loads((root / "ui" / "package.json").read_text(encoding="utf-8"))
    ui_ver = str(ui_pkg.get("version", "")).strip()
    expected_ui_ver = pep440_to_npm_semver(version)
    if ui_ver not in (version, expected_ui_ver):
        raise ValueError(
            f"ui/package.json version {ui_ver!r} does not match agentos/__version__.py {version!r} "
            f"(expected {expected_ui_ver!r})"
        )

    if tag is not None:
        clean_tag = tag.strip()
        if clean_tag.startswith("refs/tags/"):
            clean_tag = clean_tag[len("refs/tags/"):]
        if not clean_tag.startswith("v"):
            raise ValueError(f"Release tag {clean_tag!r} must start with 'v'")
        tag_ver = clean_tag[1:]
        if tag_ver != version:
            raise ValueError(
                f"Release tag {clean_tag!r} ({tag_ver}) does not match agentos/__version__.py ({version})"
            )

    return version


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify AgentOS version consistency.")
    parser.add_argument("--tag", default=None, help="Git tag name (e.g. v2.0.0a1) to verify against __version__.")
    parser.add_argument("--print", dest="print_only", action="store_true", help="Print the verified version string.")
    args = parser.parse_args()

    try:
        version = verify_version(tag=args.tag)
    except Exception as exc:
        print(f"[FAIL] Version check failed: {exc}", file=sys.stderr)
        return 1

    if args.print_only:
        print(version)
    else:
        msg = f"[OK] Version verified: {version}"
        if args.tag:
            msg += f" (matches tag {args.tag})"
        print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
