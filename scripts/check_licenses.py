#!/usr/bin/env python3
"""Runtime dependency license gate using pip-licenses (fails on GPL/AGPL)."""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_LICENSE_RE = re.compile(r"\b(?:A?GPL|AGPLv\d+|GPLv\d+)\b", re.IGNORECASE)


def check_licenses(
    python_exe: str | None = None,
    pip_licenses_exe: str | None = None,
    allow_unknown: bool = True,
) -> tuple[int, list[dict], list[str]]:
    """Run pip-licenses --format=json and fail on GPL/AGPL runtime dependencies."""
    if pip_licenses_exe:
        cmd = [pip_licenses_exe, "--format=json"]
    else:
        cmd = [sys.executable, "-m", "piplicenses", "--format=json"]
    if python_exe:
        cmd.extend(["--python", python_exe])

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return 1, [], [f"pip-licenses failed (rc={res.returncode}): {res.stderr.strip()}"]

    try:
        pkgs = json.loads(res.stdout.lstrip("\ufeff"))
    except json.JSONDecodeError as exc:
        return 1, [], [f"Invalid JSON from pip-licenses: {exc}"]

    failures: list[str] = []
    for pkg in pkgs:
        name = str(pkg.get("Name", "unknown"))
        ver = str(pkg.get("Version", "unknown"))
        lic = str(pkg.get("License", "UNKNOWN")).strip()
        if FORBIDDEN_LICENSE_RE.search(lic):
            failures.append(f"[FAIL] Forbidden copyleft license on runtime package {name}=={ver}: {lic}")
        elif not allow_unknown and lic.upper() == "UNKNOWN":
            failures.append(f"[FAIL] Unknown license on runtime package {name}=={ver}")

    return (1 if failures else 0), pkgs, failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Check runtime dependencies for GPL/AGPL licenses.")
    parser.add_argument("--python", default=None, help="Target Python interpreter for the runtime virtualenv.")
    parser.add_argument("--pip-licenses-bin", default=None, help="Path to pip-licenses executable.")
    parser.add_argument("--fail-on-unknown", action="store_true", help="Also fail if any package reports UNKNOWN.")
    args = parser.parse_args()

    rc, pkgs, failures = check_licenses(
        python_exe=args.python,
        pip_licenses_exe=args.pip_licenses_bin,
        allow_unknown=not args.fail_on_unknown,
    )
    print(f"Inspected {len(pkgs)} runtime packages with pip-licenses.")
    for pkg in pkgs:
        lic = str(pkg.get("License", "")).strip()
        if lic.upper() == "UNKNOWN":
            print(f"  [INFO] {pkg.get('Name')}=={pkg.get('Version')} reports UNKNOWN metadata license")
    for err in failures:
        print(err, file=sys.stderr)
    if rc == 0:
        print("[OK] Runtime dependency license check PASSED (0 GPL/AGPL dependencies).")
    else:
        print("[!] Runtime dependency license check FAILED.", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
