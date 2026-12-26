#!/usr/bin/env python3
"""Verify CycloneDX JSON SBOMs contain required AgentOS and pinned dependency entries."""

import argparse
import json
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from check_version import read_agentos_version  # noqa: E402


def load_pyproject_specifiers(root: Path = ROOT) -> dict[str, Requirement]:
    """Load dependency Requirements from [project].dependencies in pyproject.toml."""
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    out: dict[str, Requirement] = {}
    for raw in data.get("project", {}).get("dependencies", []):
        req = Requirement(raw)
        out[req.name.lower()] = req
    return out


def verify_python_sbom(sbom_path: Path, root: Path = ROOT) -> list[str]:
    """Check Python CycloneDX SBOM structure, agentos version, and crewai/litellm/pypdf pins."""
    doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{sbom_path}: expected bomFormat='CycloneDX', got {doc.get('bomFormat')!r}")

    components = doc.get("components", [])
    by_name: dict[str, str] = {}
    for comp in components:
        name = str(comp.get("name", "")).strip().lower()
        ver = str(comp.get("version", "")).strip()
        if name:
            by_name[name] = ver

    expected_ver = read_agentos_version(root)
    # The distribution is published as "agentos-secure" (the import package stays "agentos"); SBOM tools may report
    # the normalized form "agentos_secure".
    own = by_name.get("agentos-secure") or by_name.get("agentos_secure")
    if own != expected_ver:
        raise ValueError(
            f"{sbom_path}: expected agentos-secure=={expected_ver}, got {own!r}"
        )

    specs = load_pyproject_specifiers(root)
    verified = [f"agentos=={expected_ver}"]
    for pkg in ("crewai", "litellm", "pypdf"):
        ver_str = by_name.get(pkg)
        if not ver_str:
            raise ValueError(f"{sbom_path}: missing required dependency {pkg!r}")
        req = specs.get(pkg)
        if req and req.specifier and Version(ver_str) not in req.specifier:
            raise ValueError(
                f"{sbom_path}: {pkg}=={ver_str} does not satisfy pyproject.toml specifier {req.specifier}"
            )
        verified.append(f"{pkg}=={ver_str} (matches {req.specifier if req else 'any'})")

    return verified


def verify_ui_sbom(sbom_path: Path) -> int:
    """Check UI CycloneDX JSON SBOM structure and core frontend components."""
    doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{sbom_path}: expected bomFormat='CycloneDX', got {doc.get('bomFormat')!r}")
    components = doc.get("components", [])
    names = {str(c.get("name", "")).strip().lower() for c in components}
    for req in ("react", "react-dom", "axios"):
        if req not in names:
            raise ValueError(f"{sbom_path}: missing expected UI component {req!r}")
    return len(components)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate generated Python and UI CycloneDX SBOMs.")
    parser.add_argument("--python-sbom", required=True, help="Path to Python CycloneDX JSON SBOM.")
    parser.add_argument("--ui-sbom", default=None, help="Optional path to UI CycloneDX JSON SBOM.")
    args = parser.parse_args()

    try:
        verified = verify_python_sbom(Path(args.python_sbom))
        print(f"[OK] Python SBOM verified ({args.python_sbom}): " + ", ".join(verified))
        if args.ui_sbom:
            count = verify_ui_sbom(Path(args.ui_sbom))
            print(f"[OK] UI SBOM verified ({args.ui_sbom}): {count} components")
    except Exception as exc:
        print(f"[FAIL] SBOM verification failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
