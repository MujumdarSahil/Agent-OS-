"""P2: write paper/artifact/IMAGE.md: the pinned base digest, the lock file's sha256 and the built image's ID.

    python paper/artifact/record_image.py agentos-artifact:p2

The image ID is the sha256 of the image config. It identifies the exact environment the numbers were produced in, on
the machine that built it. Rebuilding from the same Dockerfile and lock file gives the same packages, but the ID can
differ, because the apt layer (make, git) is not pinned to a snapshot. See README "Known limitations".
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

ART = Path(__file__).resolve().parent


def main() -> int:
    image = sys.argv[1] if len(sys.argv) > 1 else "agentos-artifact:p2"
    image_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], capture_output=True,
                              text=True, check=True).stdout.strip()
    base = re.search(r"^FROM (\S+)", (ART / "Dockerfile").read_text(encoding="utf-8"), re.M)
    lock = hashlib.sha256((ART / "requirements.lock").read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    text = ("# Artifact image\n\n"
            "Written by `make record-image` (paper/artifact/record_image.py). Do not edit by hand.\n\n"
            "| | |\n| --- | --- |\n"
            f"| Base image (pinned in Dockerfile) | `{base[1] if base else '?'}` |\n"
            f"| requirements.lock sha256 (LF line endings) | `{lock}` |\n"
            f"| Built image tag | `{image}` |\n"
            f"| Built image ID (config digest) | `{image_id}` |\n")
    (ART / "IMAGE.md").write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
