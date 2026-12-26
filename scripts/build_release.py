#!/usr/bin/env python3
"""Build UI bundle + deterministic wheel and sdist artifacts into an output directory."""

import argparse
import gzip
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def resolve_source_date_epoch(explicit: int | None = None) -> int:
    """Resolve SOURCE_DATE_EPOCH from arg, environment, or HEAD commit timestamp."""
    if explicit is not None:
        return explicit
    env_val = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if env_val:
        return int(env_val)
    res = subprocess.run(
        ["git", "log", "-1", "--format=%ct"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    return int(res.stdout.strip())


def normalize_sdist_tar_gz(sdist_path: Path, epoch: int) -> None:
    """Rewrite an sdist .tar.gz deterministically using SOURCE_DATE_EPOCH."""
    entries: list[tuple[tarfile.TarInfo, bytes | None]] = []
    with tarfile.open(sdist_path, "r:gz") as src:
        for member in src.getmembers():
            data: bytes | None = None
            if member.isfile():
                extracted = src.extractfile(member)
                data = extracted.read() if extracted is not None else b""
            info = tarfile.TarInfo(name=member.name)
            info.type = member.type
            info.size = len(data) if data is not None else 0
            info.mode = 0o755 if member.isdir() else (0o755 if (member.mode & 0o111) else 0o644)
            info.mtime = epoch
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            if member.issym() or member.islnk():
                info.linkname = member.linkname
            entries.append((info, data))

    entries.sort(key=lambda item: item[0].name)

    tmp_path = sdist_path.with_suffix(".gz.tmp")
    with open(tmp_path, "wb") as raw_f:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            compresslevel=9,
            fileobj=raw_f,
            mtime=epoch,
        ) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as dst:
                for info, data in entries:
                    if data is not None:
                        dst.addfile(info, io.BytesIO(data))
                    else:
                        dst.addfile(info)
    os.replace(tmp_path, sdist_path)


def run_build(
    outdir: Path,
    epoch: int,
    skip_ui: bool = False,
    no_isolation: bool = False,
) -> tuple[Path, Path]:
    """Build UI into agentos_server/static/, build sdist + wheel, and normalize sdist."""
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}

    if not skip_ui:
        npm_cmd = "npm.cmd" if os.name == "nt" else "npm"
        subprocess.run([npm_cmd, "run", "build:package"], cwd=str(ROOT / "ui"), env=env, check=True)

    static_index = ROOT / "agentos_server" / "static" / "index.html"
    if not static_index.is_file():
        raise FileNotFoundError(f"Built UI index missing at {static_index}")

    outdir.mkdir(parents=True, exist_ok=True)
    for old in outdir.glob("agentos_secure-*"):
        if old.is_file():
            old.unlink()

    build_cmd = [sys.executable, "-m", "build", "--outdir", str(outdir)]
    if no_isolation:
        build_cmd.append("--no-isolation")
    build_cmd.append(str(ROOT))
    subprocess.run(build_cmd, cwd=str(ROOT), env=env, check=True)

    wheels = list(outdir.glob("agentos_secure-*.whl"))
    sdists = list(outdir.glob("agentos_secure-*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RuntimeError(f"Expected 1 wheel and 1 sdist in {outdir}, got {wheels} and {sdists}")

    normalize_sdist_tar_gz(sdists[0], epoch)
    return wheels[0], sdists[0]


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Build AgentOS release artifacts (UI + wheel + sdist).")
    parser.add_argument("--outdir", default=str(ROOT / "dist"), help="Output directory for wheel and sdist.")
    parser.add_argument("--epoch", type=int, default=None, help="Explicit SOURCE_DATE_EPOCH integer.")
    parser.add_argument("--skip-ui", action="store_true", help="Skip rebuilding UI into agentos_server/static.")
    parser.add_argument("--no-isolation", action="store_true", help="Pass --no-isolation to python -m build.")
    args = parser.parse_args()

    epoch = resolve_source_date_epoch(args.epoch)
    outdir = Path(args.outdir).resolve()
    wheel, sdist = run_build(outdir, epoch=epoch, skip_ui=args.skip_ui, no_isolation=args.no_isolation)
    print(f"SOURCE_DATE_EPOCH={epoch}")
    print(f"{sha256_file(wheel)}  {wheel.name}")
    print(f"{sha256_file(sdist)}  {sdist.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
