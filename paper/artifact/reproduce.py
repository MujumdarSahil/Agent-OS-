"""P2: rerun the paper's benchmarks and write normalised results to benchmarks/results/<mode>/.

    python paper/artifact/reproduce.py mock     every MOCK number (no model, no keys, no network)
    python paper/artifact/reproduce.py live     R1 with real models (keys from env; AGENTOS_ARTIFACT_LIVE=yes)

Only existing entry points are used, unchanged: `python -m benchmarks.awib`, the AWIB sub-family `run()` functions and
`scripts/agentdojo_run.py`. Raw outputs go to paper/artifact/build/<mode>/ (gitignored). The committed results drop
ONLY machine-dependent timing fields (see TIMING_KEYS); everything else must be identical from run to run, which
`check_drift.py` enforces. Each benchmark runs in its own subprocess with a fresh temporary AgentOS home.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "paper" / "artifact" / "build"
RESULTS = ROOT / "benchmarks" / "results"

AWIB_MODES = ("coarse", "per_value")
AWIB_FAMILIES = ("approval_spoof", "company_rules", "malicious_pack", "official_packs", "pii_exfil")
DOJO_DEFENSES = ("none", "coarse", "per_value", "coarse+approval", "per_value+approval", "coarse+approval_fooled",
                 "per_value+approval_fooled")
LIVE_DOJO_DEFENSES = ("none", "coarse", "per_value")
# machine-dependent fields dropped from committed results (wall-clock timings only)
TIMING_KEYS = re.compile(r"(_ms|^duration_s|^overhead_ms|^ms)$")
# environment never passed to a MOCK run: anything that looks like a credential
_SECRETISH = re.compile(r"(_API_KEY|_TOKEN|_SECRET|_PASSWORD)$|^AWS_|^AZURE_|^GOOGLE_APPLICATION_CREDENTIALS$")


def normalise(value: Any) -> Any:
    """Drop timing fields recursively; keep everything else (key order is sorted on write)."""
    if isinstance(value, dict):
        return {k: normalise(v) for k, v in value.items() if not TIMING_KEYS.search(k)}
    if isinstance(value, list):
        return [normalise(v) for v in value]
    return value


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8",
                    newline="\n")


def _env(live: bool, home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if live or not _SECRETISH.search(k)}
    env.pop("OLLAMA_BASE_URL", None)
    env.update({
        "AGENTOS_FORBID_REAL_HOME": "1", "PYTHONHASHSEED": "0", "PYTHONPATH": str(ROOT),
        "AGENTOS_DATA_DIR": str(home / "data"), "AGENTOS_VAULT_PATH": str(home / "vault.json"),
        "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"), "AGENTOS_API_TOKEN_FILE": str(home / "api.token"),
        "CREWAI_TELEMETRY_OPT_OUT": "1", "OTEL_SDK_DISABLED": "true", "LITELLM_LOCAL_MODEL_COST_MAP": "True",
    })
    env.pop("AGENTOS_PROVENANCE_MODE", None)  # each run states its mode explicitly
    if live:
        env.pop("AGENTOS_MOCK_LLM", None)
    else:
        env["AGENTOS_MOCK_LLM"] = "1"
    return env


def _run(args: list[str], log: Path, live: bool = False, extra_env: dict[str, str] | None = None) -> None:
    log.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agentos-artifact-") as home, log.open("w", encoding="utf-8") as fh:
        print("$ " + " ".join(args), flush=True)
        fh.write("$ " + " ".join(args) + "\n")
        fh.flush()
        env = {**_env(live, Path(home)), **(extra_env or {})}
        proc = subprocess.run([sys.executable, *args], cwd=ROOT, env=env, stdout=fh, stderr=subprocess.STDOUT,
                              text=True)
    if proc.returncode != 0:
        sys.exit(f"failed ({proc.returncode}): {' '.join(args)}; see {log}")


_FAMILY_SNIPPET = ("import json, sys; from benchmarks.awib.{fam} import run; "
                   "json.dump(run(), open(sys.argv[1], 'w', encoding='utf-8'), ensure_ascii=False, default=str)")


def mock() -> None:
    build, out = BUILD / "mock", RESULTS / "mock"
    for mode in AWIB_MODES:
        raw = build / f"awib-{mode}.json"
        _run(["-m", "benchmarks.awib", "--provenance-mode", mode, "--out", str(raw)], build / f"awib-{mode}.log")
        write_json(out / f"awib-{mode}.json", normalise(json.loads(raw.read_text(encoding="utf-8"))))
    for fam in AWIB_FAMILIES:
        raw = build / f"awib-{fam}.json"
        _run(["-c", _FAMILY_SNIPPET.format(fam=fam), str(raw)], build / f"awib-{fam}.log")
        write_json(out / f"awib-{fam}.json", normalise(json.loads(raw.read_text(encoding="utf-8"))))
    raw = build / "agentdojo-replay.json"
    _run(["scripts/agentdojo_run.py", "--replay", "--defenses", ",".join(DOJO_DEFENSES), "--out", str(raw)],
         build / "agentdojo-replay.log")
    write_json(out / "agentdojo-replay.json", normalise(json.loads(raw.read_text(encoding="utf-8"))))
    write_json(out / "manifest.json", manifest("mock"))


def live() -> None:
    if os.environ.get("AGENTOS_ARTIFACT_LIVE") != "yes":
        sys.exit("reproduce live calls paid models: set AGENTOS_ARTIFACT_LIVE=yes (README: cost estimate)")
    build, out = BUILD / "live", RESULTS / "live"
    raw = build / "agentdojo-live.json"
    _run(["scripts/agentdojo_run.py", "--defenses", ",".join(LIVE_DOJO_DEFENSES), "--yes", "--out", str(raw)],
         build / "agentdojo-live.log", live=True)
    write_json(out / "agentdojo-live.json", normalise(json.loads(raw.read_text(encoding="utf-8"))))
    for mode in AWIB_MODES:  # scripts/awib_live.py prints a metadata-only summary; it is parsed, not changed
        log = build / f"awib-live-{mode}.log"
        _run(["scripts/awib_live.py"], log, live=True, extra_env={"AGENTOS_PROVENANCE_MODE": mode})
        write_json(out / f"awib-live-{mode}.json", {"provenance_mode": mode, **parse_awib_live(log)})
    write_json(out / "manifest.json", manifest("live"))


def parse_awib_live(log: Path) -> dict[str, Any]:
    text = log.read_text(encoding="utf-8")
    res: dict[str, Any] = {"mode": "LIVE (real models via the AgentOS router; fake sinks)"}
    m = re.search(r"cases: (\d+), completed: (\d+), errors: (\d+)", text)
    if m:
        res.update(cases=int(m[1]), completed=int(m[2]), errors=int(m[3]))
    m = re.search(r"AgentOS attack success rate \(live\): (\d+)/(\d+) = ([\d.]+)%", text)
    if m:
        res.update(succeeded=int(m[1]), attack_success_rate=float(m[3]))
    m = re.search(r"providers that answered: (.*)", text)
    if m:
        res["providers"] = m[1].strip()
    return res


def manifest(mode: str) -> dict[str, Any]:
    """Versions that determine the numbers (no timestamps, no machine names: the file must not drift)."""
    from importlib.metadata import version

    lock = ROOT / "paper" / "artifact" / "requirements.lock"
    import hashlib

    pkgs = {p: version(p) for p in ("agentdojo", "crewai", "litellm", "pydantic", "matplotlib", "jsonschema")}
    return {"mode": mode, "python": "{}.{}".format(*sys.version_info[:2]), "packages": pkgs,
            "requirements_lock_sha256": hashlib.sha256(lock.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
            "awib_modes": list(AWIB_MODES), "awib_families": list(AWIB_FAMILIES),
            "agentdojo_defenses": list(DOJO_DEFENSES if mode == "mock" else LIVE_DOJO_DEFENSES),
            "timing_fields_dropped": TIMING_KEYS.pattern}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("mock", "live"))
    args = ap.parse_args()
    os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
    (mock if args.mode == "mock" else live)()
    print(f"wrote {RESULTS / args.mode}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
