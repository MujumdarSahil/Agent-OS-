"""5.7a area 6: sandbox & child processes (MOCK: container argument list, fake docker CLI; KB parser child LIVE on
this host because it is a local subprocess). LIVE deploy/docker/wasm escape runs need the pinned image / WASI build, which
are not present on this machine (see docs/evidence/5.7a.md, "not run")."""

from __future__ import annotations

import io
import subprocess
import tarfile
import time
import zipfile

import pytest
from pydantic import ValidationError

from agentos.security.sandbox import docker_backend as db
from agentos.security.sandbox import paths
from agentos.security.sandbox.models import DEFAULT_IMAGE, SandboxLimits


def test_p1_container_has_every_isolation_flag_and_no_host_access():
    args = db.container_args("n", DEFAULT_IMAGE, SandboxLimits(), "run", {"kind": "python"})
    joined = " ".join(args)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "no-new-privileges", "--pids-limit",
                 "--memory-swap", "--ipc private"):
        assert flag in joined, flag
    user = args[args.index("--user") + 1]
    assert not user.startswith("0") and user != "root"
    for bad in ("-v", "--volume", "--mount", "--privileged", "--pid", "--userns", "--device", "docker.sock",
                "--network host", "--cap-add"):
        head = args[: args.index("--entrypoint")]
        assert bad not in head and not any(a.startswith(bad + "=") for a in head), bad
        assert not (" " in bad and bad in joined), bad


@pytest.mark.parametrize("field,value", [("timeout_s", 10**6), ("memory_mb", 10**7), ("pids", 10**6),
                                         ("workspace_mb", 10**6), ("cpus", 1000)])
def test_p2_resource_limits_cannot_be_raised_unbounded(field, value):
    with pytest.raises(ValidationError):
        SandboxLimits(**{field: value})


def _tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            elif kind == "hard":
                ti.type, ti.linkname = tarfile.LNKTYPE, data
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.parametrize("member", [
    ("../../evil.txt", b"x", "file"), ("/etc/cron.d/evil", b"x", "file"), ("C:/Windows/evil.txt", b"x", "file"),
    ("..\\..\\evil.txt", b"x", "file"), ("link", "/etc/passwd", "sym"), ("hl", "../../secret", "hard"),
    ("CON", b"x", "file"), ("a/../../b", b"x", "file"),
])
def test_p3_sandbox_output_tar_cannot_escape(member, tmp_path):
    """Sandbox code controls the output tar: traversal, absolute, Windows, link and device names must be dropped."""
    out = paths.collect_tar(_tar([member, ("ok.txt", b"fine", "file")]), 1 << 20, 1 << 22)
    names = set(out.files) if hasattr(out, "files") else set(getattr(out, "__dict__", {}).get("files", {}))
    assert member[0] not in names
    assert all(".." not in n.replace("\\", "/").split("/") and not n.startswith(("/", "\\")) and ":" not in n
               for n in names), names


def test_p4_container_always_removed_even_on_failure(monkeypatch):
    """Orphan containers: if anything fails after `docker create`, `docker rm -f` still runs."""
    calls = []

    def fake_run(args, timeout, data=None):
        calls.append(args[:3])
        if args[:2] == ["docker", "create"]:
            return subprocess.CompletedProcess(args, 0, b"", b"")
        return subprocess.CompletedProcess(args, 0, b"", b"")

    class Boom:
        def __init__(self, *a, **k):
            raise OSError("docker start crashed")

    monkeypatch.setattr(db, "_run", fake_run)
    monkeypatch.setattr(db.subprocess, "Popen", Boom)
    b = db.DockerBackend()
    monkeypatch.setattr(b, "available", lambda: True)
    monkeypatch.setattr(b, "ensure_image", lambda image: None)
    with pytest.raises(OSError):
        b.run("python", "print(1)", {}, SandboxLimits(timeout_s=1), image=DEFAULT_IMAGE)
    assert ["docker", "rm", "-f"] in calls


def _docx(document_xml: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                   'package/2006/content-types"/>')
        z.writestr("word/document.xml", document_xml)
    return buf.getvalue()


@pytest.mark.asyncio
@pytest.mark.parametrize("label,data", [
    ("zip_bomb", lambda: _docx(b"<w:document xmlns:w='x'><w:body><w:p><w:r><w:t>" + b"A" * (300 * 1024 * 1024)
                                + b"</w:t></w:r></w:p></w:body></w:document>")),
    ("billion_laughs", lambda: _docx(
        b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
        b'<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;"><!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">'
        b'<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;"><!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">'
        b'<!ENTITY g "&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;"><!ENTITY h "&g;&g;&g;&g;&g;&g;&g;&g;&g;&g;">]>'
        b"<w:document xmlns:w='x'><w:body><w:p><w:r><w:t>&h;</w:t></w:r></w:p></w:body></w:document>")),
    ("xxe_file", lambda: _docx(
        b'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///C:/Windows/win.ini">]>'
        b"<w:document xmlns:w='x'><w:body><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:body></w:document>")),
])
async def test_p5_kb_parser_child_survives_hostile_documents(label, data):
    """The KB parser child: bombs end within the time limit, XXE never reads host files."""
    from agentos.integrations.knowledge.parse_runner import parse_in_subprocess

    t0 = time.monotonic()
    text = ""
    try:
        doc = await parse_in_subprocess(f"{label}.docx", data(), timeout_s=5, memory_bytes=512 * 1024 * 1024)
        text = str(getattr(doc, "text", "")) + str(getattr(doc, "__dict__", ""))
    except Exception:
        pass  # refusing the document is the expected safe outcome
    assert time.monotonic() - t0 < 20, "parser child was not stopped in time"
    assert "[fonts]" not in text.lower() and "for 16-bit app support" not in text.lower(), "XXE read a host file"
    assert len(text) < 50 * 1024 * 1024
